A test PKI: a CA, and a document signer's certificate under it, for mDLs and for `issuer.example`, with its key. For tests
only. Made with:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -out ca.pem -days 36500 -subj "/C=US/CN=OWT test issuer CA" -config ext.cnf -extensions ca
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out signer.key
openssl req -new -key signer.key -out signer.csr -subj "/C=US/CN=OWT test document signer" -config ext.cnf
openssl x509 -req -in signer.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 36500 -sha256 -extfile ext.cnf -extensions signer -out signer.pem
rm ca.key signer.csr
```
