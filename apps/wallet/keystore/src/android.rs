use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use owt_didcomm::PublicKey;
use owt_holder::error::problem;
use owt_holder::{AgentError, KeyChip, KeyStore, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{Manager, Runtime};
use zeroize::Zeroizing;

/// The plugin. Then the app's state has an `Arc<Keystore<R>>`.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("owt-keystore")
        .setup(|app, api| {
            let handle = api.register_android_plugin("org.openwallet.keystore", "KeystorePlugin")?;
            app.manage(Arc::new(Keystore { handle, asking: Default::default() }));
            Ok(())
        })
        .build()
}

pub struct Keystore<R: Runtime> {
    handle: PluginHandle<R>,
    /// The person is asked one thing at a time.
    asking: tokio::sync::Mutex<()>,
}

impl<R: Runtime> fmt::Debug for Keystore<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keystore")
    }
}

#[derive(Deserialize)]
struct Made {
    name: String,
    jwk: Value,
    level: String,
}

#[derive(Deserialize)]
struct Signed {
    /// DER, in base64.
    signature: String,
}

#[derive(Deserialize)]
struct Has {
    has: bool,
}

#[derive(Deserialize)]
struct Loaded {
    key: Option<String>,
}

#[derive(Deserialize)]
struct Nothing {}

impl<R: Runtime> Keystore<R> {
    /// Ask the Kotlin side, and wait: for what is quick and asks the person nothing.
    fn call<T: DeserializeOwned>(&self, command: &str, args: Value) -> std::result::Result<T, String> {
        self.handle.run_mobile_plugin(command, args).map_err(|e| e.to_string())
    }

    async fn call_async<T: DeserializeOwned>(&self, command: &str, args: Value) -> Result<T> {
        self.handle.run_mobile_plugin_async(command, args).await.map_err(|e| problem(e.to_string()))
    }
}

#[async_trait]
impl<R: Runtime> KeyChip for Keystore<R> {
    async fn make_key(&self) -> Result<(String, PublicKey)> {
        let made: Made = self.call_async("makeKey", json!({})).await?;
        tracing::info!(level = made.level, "a credential key in the Keystore");
        Ok((made.name, PublicKey::from_jwk(&made.jwk)?))
    }

    async fn sign(&self, name: &str, message: &[u8]) -> Result<Vec<u8>> {
        let _one = self.asking.lock().await;
        let signed: Signed = self.call_async("sign", json!({ "name": name, "message": B64.encode(message) })).await?;
        let der = B64.decode(signed.signature).map_err(|e| problem(e.to_string()))?;
        let signature = p256::ecdsa::Signature::from_der(&der).map_err(|_| problem("the Keystore's signature isn't one of ECDSA"))?;
        Ok(signature.to_bytes().to_vec())
    }

    fn has(&self, name: &str) -> Result<bool> {
        self.call::<Has>("hasKey", json!({ "name": name })).map(|answer| answer.has).map_err(problem)
    }

    fn delete(&self, name: &str) -> Result<()> {
        self.call::<Nothing>("deleteKey", json!({ "name": name })).map(|_| ()).map_err(problem)
    }
}

fn locked(error: impl fmt::Display) -> AgentError {
    AgentError::Unlock(format!("Android Keystore: {error}"))
}

impl<R: Runtime> KeyStore for Keystore<R> {
    fn load(&self, wallet_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let loaded: Loaded = self.call("loadWalletKey", json!({ "id": wallet_id })).map_err(locked)?;
        loaded.key.map(|key| B64.decode(Zeroizing::new(key).as_bytes()).map(Zeroizing::new).map_err(locked)).transpose()
    }

    fn store(&self, wallet_id: &str, key: &[u8]) -> Result<()> {
        self.call::<Nothing>("storeWalletKey", json!({ "id": wallet_id, "key": B64.encode(key) })).map(|_| ()).map_err(locked)
    }

    fn delete(&self, wallet_id: &str) -> Result<()> {
        self.call::<Nothing>("deleteWalletKey", json!({ "id": wallet_id })).map(|_| ()).map_err(locked)
    }

    fn service(&self) -> String {
        "android-keystore".into()
    }
}
