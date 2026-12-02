#!/bin/bash
# Python (aiohttp, urllib3, httpx h2, cloudscraper), PHP (curl, curl h2,
# streams, Guzzle), Java HttpClient, Ruby net/http. Needs: python venv at
# $VENV with those packages, php-cli php-curl composer, openjdk, ruby.
# Install Guzzle first (with network): (cd php && composer require guzzlehttp/guzzle)
VENV=${VENV:-/tmp/imp}
CA=${CA:-../../../rec/ca.pem}
for v in $(env | grep -i _proxy | cut -d= -f1); do unset "$v"; done
U="https://capture.test:8443/r?label="

REQUESTS_CA_BUNDLE=$CA $VENV/bin/python - <<'PY'
import asyncio, aiohttp, urllib3, httpx, cloudscraper, warnings
warnings.filterwarnings("ignore")
U = "https://capture.test:8443/r?label="
async def aio():
    async with aiohttp.ClientSession() as s:
        async with s.get(U + "lib-python-aiohttp", ssl=False) as r:
            await r.text()
for label, fn in {
    "lib-python-aiohttp": lambda: asyncio.run(aio()),
    "lib-python-urllib3": lambda: urllib3.PoolManager(cert_reqs="CERT_NONE").request("GET", U + "lib-python-urllib3"),
    "lib-python-httpx-h2": lambda: httpx.Client(http2=True, verify=False).get(U + "lib-python-httpx-h2"),
    "imp-python-cloudscraper": lambda: cloudscraper.create_scraper().get(U + "imp-python-cloudscraper"),
}.items():
    try:
        fn(); print(label, "OK")
    except Exception as e:
        print(label, "FAIL", str(e)[:120])
PY

php -r '$c=curl_init("'$U'lib-php-curl"); curl_setopt_array($c,[CURLOPT_SSL_VERIFYPEER=>0,CURLOPT_SSL_VERIFYHOST=>0,CURLOPT_RETURNTRANSFER=>1]); echo curl_exec($c)!==false?"lib-php-curl OK\n":"FAIL\n";'
php -r '$c=curl_init("'$U'lib-php-curl-h2"); curl_setopt_array($c,[CURLOPT_SSL_VERIFYPEER=>0,CURLOPT_SSL_VERIFYHOST=>0,CURLOPT_RETURNTRANSFER=>1,CURLOPT_HTTP_VERSION=>CURL_HTTP_VERSION_2TLS]); echo curl_exec($c)!==false?"lib-php-curl-h2 OK\n":"FAIL\n";'
php -r '$x=stream_context_create(["ssl"=>["verify_peer"=>false,"verify_peer_name"=>false]]); echo @file_get_contents("'$U'lib-php-streams",false,$x)!==false?"lib-php-streams OK\n":"FAIL\n";'
(cd php 2>/dev/null && php -r 'require "vendor/autoload.php"; (new GuzzleHttp\Client(["verify"=>false]))->get("'$U'lib-php-guzzle"); echo "lib-php-guzzle OK\n";')

cat > /tmp/J.java <<'JAVA'
import java.net.http.*; import java.net.*; import javax.net.ssl.*; import java.security.cert.X509Certificate;
public class J { public static void main(String[] a) throws Exception {
  TrustManager[] t = { new X509TrustManager() { public void checkClientTrusted(X509Certificate[] c, String s) {}
    public void checkServerTrusted(X509Certificate[] c, String s) {} public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; } } };
  SSLContext ctx = SSLContext.getInstance("TLS"); ctx.init(null, t, null);
  HttpClient c = HttpClient.newBuilder().sslContext(ctx).proxy(HttpClient.Builder.NO_PROXY).build();
  c.send(HttpRequest.newBuilder(URI.create("https://capture.test:8443/r?label=lib-java-httpclient")).build(), HttpResponse.BodyHandlers.discarding());
  System.out.println("lib-java-httpclient OK"); } }
JAVA
java -Djdk.internal.httpclient.disableHostnameVerification=true /tmp/J.java 2>&1 | tail -1
ruby -rnet/http -ropenssl -e 'u=URI("'$U'lib-ruby-nethttp"); h=Net::HTTP.new(u.host,u.port,nil); h.use_ssl=true; h.verify_mode=OpenSSL::SSL::VERIFY_NONE; h.request(Net::HTTP::Get.new(u)); puts "lib-ruby-nethttp OK"'
