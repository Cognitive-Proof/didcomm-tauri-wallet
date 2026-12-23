A test PKI: a CA, and a verifier's certificate under it for `localhost`, with its key. For tests only. Made with:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -out ca.pem -days 36500 -subj "/CN=OWT test verifier CA" -config ext.cnf -extensions ca
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out verifier.key
openssl req -new -key verifier.key -out verifier.csr -subj "/CN=OWT test verifier" -config ext.cnf
openssl x509 -req -in verifier.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 36500 -sha256 -extfile ext.cnf -extensions verifier -out verifier.pem
rm ca.key verifier.csr
```
