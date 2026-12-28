# Synthetic Open OnDemand portal template for offline self-tests
---
servername: hpc.example.test
port: 443
ssl:
- SSLCertificateFile "/etc/ssl/certs/ondemand.crt"
- SSLCertificateKeyFile "/etc/ssl/private/ondemand.key"
host_regex: "__OOD_COMPUTE_HOST_REGEX__"
root_uri: false
node_uri: "/node"
rnode_uri: "/rnode"
pun_pre_hook_root_cmd: "/usr/local/sbin/ood-pun-pre-hook.sh"
lua_root: "/etc/ood/config/lua"
user_map_cmd: "/usr/local/sbin/ood-user-map.py"
logout_redirect: "/oidc?logout=https%3A%2F%2Fhpc.example.test"
auth:
- AuthType openid-connect
- Require valid-user
oidc_uri: "/oidc"
oidc_discover_uri: "/login"
oidc_discover_root: "/var/www/ood/public/login"
dex: false
custom_vhost_directives:
- RewriteEngine On
- RewriteCond %{HTTP_HOST} ^192\.0\.2\.11(:443)?$
- RewriteRule ^/(.*)$ https://hpc.example.test/$1 [R=302,L]
- OIDCCryptoPassphrase "__OOD_OIDC_CRYPTO_PASSPHRASE__"
- ProxyPass /ops-portal/ http://127.0.0.1:18080/
- ProxyPassReverse /ops-portal/ http://127.0.0.1:18080/
- ProxyPass /archive-search/ http://192.0.2.11:8088/
- ProxyPassReverse /archive-search/ http://192.0.2.11:8088/
