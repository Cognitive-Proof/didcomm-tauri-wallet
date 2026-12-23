A test CA, and the certificate of an https server on `localhost` under it, with its key. For tests only. Made with:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -out ca.pem -days 36500 -subj "/CN=OWT test TLS CA" -config ext.cnf -extensions ca
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=localhost" -config ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 36500 -sha256 -extfile ext.cnf -extensions server -out server.pem
rm ca.key server.csr
```
