HTTPS for the web UI (recommended, required in practice when users sign in with Active Directory)

Put two PEM files here, then run ./install.sh again:

  tls.crt   server certificate issued by your company CA for this server's DNS name
            (append the intermediate CA certificates after the server certificate)
  tls.key   the matching private key, unencrypted (no passphrase)

Create a key and a certificate request to send to your CA (run on this server; openssl is offline):

  openssl req -new -newkey rsa:3072 -nodes -keyout tls.key -out cmp.csr \
    -subj "/CN=cmp.example.local" -addext "subjectAltName=DNS:cmp.example.local"

The files stay on this server: they are not part of the bundle and not stored in the database.
