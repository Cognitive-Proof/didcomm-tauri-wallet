package org.openwallet.keystore

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class NameArgs {
  lateinit var name: String
}

@InvokeArg
class SignArgs {
  lateinit var name: String
  /** In base64. */
  lateinit var message: String
}

@InvokeArg
class WalletArgs {
  lateinit var id: String
  /** In base64. */
  var key: String? = null
}

/** For how many seconds an approval is good: long enough to sign for each copy of a credential. */
private const val APPROVED_FOR = 10

private const val CREDENTIAL = "owt-credential-"
private const val WALLET = "owt-wallet-"

@TauriPlugin
class KeystorePlugin(private val activity: Activity) : Plugin(activity) {
  /** The Keystore takes its time: not on the main thread. */
  private val work = Executors.newSingleThreadExecutor()
  private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
  private val files by lazy { activity.getSharedPreferences("owt-keystore", Context.MODE_PRIVATE) }

  /** When the person last approved something here, by the clock that doesn't stop. */
  private var approvedAt: Long? = null

  private fun answer(invoke: Invoke, todo: () -> JSObject) {
    work.execute {
      try {
        invoke.resolve(todo())
      } catch (e: Exception) {
        invoke.reject(e.message ?: e.toString())
      }
    }
  }

  // Credential keys

  @Command
  fun makeKey(invoke: Invoke) = answer(invoke) {
    val guard = activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    if (!guard.isDeviceSecure) {
      throw IllegalStateException("this phone has no screen lock: set one in Android's settings, to protect your credentials")
    }
    val name = UUID.randomUUID().toString()
    val spec = KeyGenParameterSpec.Builder(CREDENTIAL + name, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .setUserAuthenticationRequired(true)
      .setUserAuthenticationParameters(APPROVED_FOR, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
      .build()
    val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
      initialize(spec)
      generateKeyPair()
    }
    val point = (pair.public as ECPublicKey).w
    val jwk = JSObject()
    jwk.put("kty", "EC")
    jwk.put("crv", "P-256")
    jwk.put("x", coordinate(point.affineX))
    jwk.put("y", coordinate(point.affineY))
    val made = JSObject()
    made.put("name", name)
    made.put("jwk", jwk)
    made.put("level", level(pair.private))
    made
  }

  private fun coordinate(number: BigInteger): String {
    val bytes = number.toByteArray()
    val fixed = ByteArray(32)
    // A leading zero for the sign, or fewer bytes than 32
    val length = minOf(bytes.size, 32)
    bytes.copyInto(fixed, 32 - length, bytes.size - length)
    return Base64.encodeToString(fixed, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
  }

  /** Where the key is, as the phone says. That is no proof to anybody else. */
  private fun level(key: PrivateKey): String {
    val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
      @Suppress("DEPRECATION")
      return if (info.isInsideSecureHardware) "hardware" else "software"
    }
    return when (info.securityLevel) {
      KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
      KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "hardware"
      else -> "software"
    }
  }

  @Command
  fun sign(invoke: Invoke) {
    val args = invoke.parseArgs(SignArgs::class.java)
    work.execute { sign(invoke, args, asked = false) }
  }

  private fun sign(invoke: Invoke, args: SignArgs, asked: Boolean) {
    try {
      // The Keystore counts unlocking the phone as an approval. We don't: the person is to see what they approve
      val recent = approvedAt?.let { SystemClock.elapsedRealtime() - it < APPROVED_FOR * 1000L } ?: false
      if (!asked && !recent) return ask(invoke, args)
      val key = keys.getKey(CREDENTIAL + args.name, null) as? PrivateKey ?: throw IllegalStateException("no such key")
      val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(key)
        update(Base64.decode(args.message, Base64.DEFAULT))
        sign()
      }
      val signed = JSObject()
      signed.put("signature", Base64.encodeToString(signature, Base64.NO_WRAP))
      invoke.resolve(signed)
    } catch (e: UserNotAuthenticatedException) {
      if (asked) invoke.reject("not approved") else ask(invoke, args)
    } catch (e: KeyPermanentlyInvalidatedException) {
      // The screen lock was taken off meanwhile, say: it will never sign again
      keys.deleteEntry(CREDENTIAL + args.name)
      invoke.reject("the key is gone")
    } catch (e: Exception) {
      invoke.reject(e.message ?: e.toString())
    }
  }

  /** Have the person approve, then sign. */
  private fun ask(invoke: Invoke, args: SignArgs) = activity.runOnUiThread {
    try {
      val answered = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          work.execute {
            approvedAt = SystemClock.elapsedRealtime()
            sign(invoke, args, asked = true)
          }
        }

        override fun onAuthenticationError(code: Int, message: CharSequence) {
          when (code) {
            BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_CANCELED -> invoke.reject("not approved")
            else -> invoke.reject("not approved: $message")
          }
        }
      }
      val prompt = BiometricPrompt.PromptInfo.Builder()
        .setTitle("Use your credentials")
        .setSubtitle("Confirm that it's you")
        .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
        .build()
      BiometricPrompt(activity as FragmentActivity, ContextCompat.getMainExecutor(activity), answered).authenticate(prompt)
    } catch (e: Exception) {
      invoke.reject(e.message ?: e.toString())
    }
  }

  @Command
  fun hasKey(invoke: Invoke) = answer(invoke) {
    val args = invoke.parseArgs(NameArgs::class.java)
    JSObject().apply { put("has", keys.containsAlias(CREDENTIAL + args.name)) }
  }

  @Command
  fun deleteKey(invoke: Invoke) = answer(invoke) {
    keys.deleteEntry(CREDENTIAL + invoke.parseArgs(NameArgs::class.java).name)
    JSObject()
  }

  // The wallet file's key

  @Command
  fun storeWalletKey(invoke: Invoke) = answer(invoke) {
    val args = invoke.parseArgs(WalletArgs::class.java)
    val alias = WALLET + args.id
    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .build()
    val wrapping = keys.getKey(alias, null) as? SecretKey ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
      init(spec)
      generateKey()
    }
    val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, wrapping) }
    val sealed = cipher.doFinal(Base64.decode(args.key!!, Base64.DEFAULT))
    val saved = files.edit().putString(args.id, text(cipher.iv) + "." + text(sealed)).commit()
    check(saved) { "the wallet's key could not be saved" }
    JSObject()
  }

  private fun text(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

  @Command
  fun loadWalletKey(invoke: Invoke) = answer(invoke) {
    val id = invoke.parseArgs(WalletArgs::class.java).id
    val sealed = files.getString(id, null)
    val wrapping = keys.getKey(WALLET + id, null) as? SecretKey
    val loaded = JSObject()
    if (sealed != null && wrapping != null) {
      val (iv, bytes) = sealed.split(".").map { Base64.decode(it, Base64.DEFAULT) }
      val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, wrapping, GCMParameterSpec(128, iv)) }
      loaded.put("key", text(cipher.doFinal(bytes)))
    }
    loaded
  }

  @Command
  fun deleteWalletKey(invoke: Invoke) = answer(invoke) {
    val id = invoke.parseArgs(WalletArgs::class.java).id
    check(files.edit().remove(id).commit()) { "the wallet's key could not be removed" }
    keys.deleteEntry(WALLET + id)
    JSObject()
  }
}
