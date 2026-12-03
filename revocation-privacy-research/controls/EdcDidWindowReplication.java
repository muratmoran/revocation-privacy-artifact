import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import org.eclipse.edc.http.spi.EdcHttpClient;
import org.eclipse.edc.iam.decentralizedclaims.spi.verification.VerifierContext;
import org.eclipse.edc.iam.did.resolution.DidPublicKeyResolverImpl;
import org.eclipse.edc.iam.did.resolution.DidResolverRegistryImpl;
import org.eclipse.edc.iam.did.web.resolution.WebDidResolver;
import org.eclipse.edc.keys.KeyParserRegistryImpl;
import org.eclipse.edc.keys.keyparsers.JwkParser;
import org.eclipse.edc.spi.monitor.ConsoleMonitor;
import org.eclipse.edc.spi.result.Result;
import org.eclipse.edc.token.TokenValidationServiceImpl;
import org.eclipse.edc.verifiablecredentials.jwt.Vcdm20JosePresentationVerifier;

import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;

/** Matched loopback measurement using EDC's native JOSE verification and DID registry. */
public class EdcDidWindowReplication {
    private static final int CACHE_MS = 250;
    private static final long WINDOW_NS = 125_000_000L;
    private static final long OFFSET_NS = 15_000_000L;
    private static final String PATH = "/issuer/did.json";
    private static final String HOLDER_KEY = "did:example:holder#local";

    public static void main(String[] args) throws Exception {
        require(args.length == 1 && (args[0].equals("scored") || args[0].equals("smoke")),
                "expected scored or smoke");
        boolean smoke = args[0].equals("smoke");
        int runCount = smoke ? 1 : 12;
        int seed = smoke ? 20261201 : 20261202;
        var random = new Random(seed);
        var mapper = new ObjectMapper();
        var keys = KeyPairGenerator.getInstance("RSA");
        keys.initialize(2048);
        var issuer = keys.generateKeyPair();
        var holder = keys.generateKeyPair();
        var requests = new ConcurrentLinkedQueue<Long>();
        var origin = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var address = "127.0.0.1:" + origin.getAddress().getPort();
        var did = "did:web:" + address.replace(":", "%3A") + ":issuer";
        var issuerKey = did + "#issuer";
        byte[] document = mapper.writeValueAsBytes(Map.of(
                "id", did, "@context", List.of("https://www.w3.org/ns/did/v1"),
                "verificationMethod", List.of(Map.of("id", issuerKey, "controller", did,
                        "type", "JsonWebKey2020",
                        "publicKeyJwk", new RSAKey.Builder((RSAPublicKey) issuer.getPublic()).build().toJSONObject()))));
        origin.createContext(PATH, exchange -> {
            try (exchange) {
                if (!exchange.getRequestMethod().equals("GET") || !exchange.getRequestURI().toString().equals(PATH)) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                requests.add(System.nanoTime());
                exchange.getResponseHeaders().set("Content-Type", "application/did+json");
                exchange.sendResponseHeaders(200, document.length);
                exchange.getResponseBody().write(document);
            }
        });
        origin.start();
        var client = new OkHttpClient.Builder().proxy(java.net.Proxy.NO_PROXY)
                .retryOnConnectionFailure(false).build();
        try {
            System.out.println(mapper.writeValueAsString(Map.of("type", "start", "mode", args[0],
                    "seed", seed, "runs", runCount, "window_ns", WINDOW_NS,
                    "offset_ns", OFFSET_NS, "cache_ms", CACHE_MS, "java_version", Runtime.version().toString())));
            int cacheGets = 0;
            for (int run = 1; run <= runCount; run++) {
                var labels = new ArrayList<String>();
                labels.addAll(Collections.nCopies(6, "status"));
                labels.addAll(Collections.nCopies(6, "no-status"));
                labels.addAll(Collections.nCopies(12, "empty"));
                Collections.shuffle(labels, random);
                var order = new ArrayList<>(List.of("direct", "cache"));
                Collections.shuffle(order, random);
                var presentations = new ArrayList<String>();
                for (int slot = 0; slot < labels.size(); slot++) {
                    var label = labels.get(slot);
                    presentations.add(label.equals("empty") ? null :
                            presentation(issuer, holder, did, issuerKey, run + "-" + slot, label.equals("status")));
                }
                System.out.println(mapper.writeValueAsString(Map.of("type", "plan", "run", run,
                        "labels", labels, "order", order)));
                for (var arm : order) {
                    int hits = measure(mapper, client, requests, "http://" + address + PATH,
                            holder, run, arm, labels, presentations);
                    if (arm.equals("cache")) {
                        cacheGets += hits;
                    }
                }
            }
            require(cacheGets > 0 && cacheGets < runCount * 12, "cache must exercise both hits and misses");
            System.out.println(mapper.writeValueAsString(Map.of("type", "complete", "runs", runCount)));
        } finally {
            origin.stop(0);
            client.connectionPool().evictAll();
            client.dispatcher().executorService().shutdown();
        }
    }

    private static int measure(ObjectMapper mapper, OkHttpClient client, ConcurrentLinkedQueue<Long> requests,
                               String targetUrl, KeyPair holder, int run, String arm,
                               List<String> labels, List<String> presentations) throws Exception {
        var calls = new AtomicInteger();
        var transport = (EdcHttpClient) Proxy.newProxyInstance(EdcHttpClient.class.getClassLoader(),
                new Class<?>[]{EdcHttpClient.class}, (ignored, method, args) -> {
                    require(method.getName().equals("execute") && args.length == 1, "unexpected HTTP client call");
                    var request = (Request) args[0];
                    require(request.method().equals("GET") && request.url().toString().equals(targetUrl),
                            "unexpected network destination");
                    calls.incrementAndGet();
                    return client.newCall(request).execute();
                });
        var monitor = new ConsoleMonitor();
        var registry = new DidResolverRegistryImpl(arm.equals("direct") ? 0 : 50, CACHE_MS, Clock.systemUTC());
        registry.register(new WebDidResolver(transport, false, mapper, monitor));
        var parsers = new KeyParserRegistryImpl();
        parsers.register(new JwkParser(mapper, monitor));
        var keys = new DidPublicKeyResolverImpl(parsers, registry);
        var verifier = new Vcdm20JosePresentationVerifier(new TokenValidationServiceImpl(),
                key -> HOLDER_KEY.equals(key) ? Result.success(holder.getPublic()) : keys.resolveKey(key));
        var context = VerifierContext.Builder.newInstance().verifier(verifier).build();

        require(requests.isEmpty(), "origin buffer must be empty at arm entry");
        long start = System.nanoTime() + 20_000_000L;
        var proofs = new ArrayList<Map<String, Object>>();
        for (int slot = 0; slot < presentations.size(); slot++) {
            var vp = presentations.get(slot);
            if (vp == null) {
                continue;
            }
            await(start + slot * WINDOW_NS + OFFSET_NS);
            long opened = System.nanoTime() - start;
            var result = context.verify(vp);
            long finished = System.nanoTime() - start;
            proofs.add(Map.of("slot", slot, "start_ns", opened, "end_ns", finished, "verified", result.succeeded()));
            if (result.failed()) {
                System.err.println(result.getFailureDetail());
            }
        }
        await(start + labels.size() * WINDOW_NS);
        var arrivals = new ArrayList<Long>();
        for (Long arrival; (arrival = requests.poll()) != null; ) {
            arrivals.add(arrival - start);
        }
        System.out.println(mapper.writeValueAsString(Map.of("type", "arm", "run", run, "arm", arm,
                "proofs", proofs, "origin_get_ns", arrivals, "http_calls", calls.get())));
        require(proofs.size() == 12, "missing proof checks");
        for (var proof : proofs) {
            long low = (int) proof.get("slot") * WINDOW_NS;
            require((boolean) proof.get("verified") && (long) proof.get("start_ns") >= low + OFFSET_NS
                    && (long) proof.get("end_ns") < low + WINDOW_NS, "proof failed or crossed a window");
        }
        require(arrivals.size() == calls.get(), "origin and transport counts differ");
        var occupied = new int[labels.size()];
        for (long at : arrivals) {
            require(at >= 0 && at < labels.size() * WINDOW_NS, "origin request outside observation interval");
            int slot = (int) (at / WINDOW_NS);
            require(!labels.get(slot).equals("empty") && ++occupied[slot] == 1,
                    "origin GET in an empty window or duplicate GET");
        }
        if (arm.equals("direct")) {
            require(arrivals.size() == 12, "direct arm missing a GET");
        }
        return arrivals.size();
    }

    private static String presentation(KeyPair issuer, KeyPair holder, String did, String issuerKey,
                                       String id, boolean hasStatus) throws Exception {
        var vc = new JWTClaimsSet.Builder().issuer(did).jwtID("urn:example:credential:" + id)
                .claim("type", List.of("VerifiableCredential"))
                .claim("credentialSubject", Map.of("id", "did:example:holder"));
        if (hasStatus) {
            vc.claim("credentialStatus", Map.of("type", "BitstringStatusListEntry", "statusPurpose", "revocation",
                    "statusListIndex", "0", "statusListCredential", "https://status.fixture.invalid/list"));
        }
        var credential = sign(vc.build(), issuer, issuerKey);
        var vp = new JWTClaimsSet.Builder().issuer("did:example:holder").jwtID("urn:example:presentation:" + id)
                .claim("type", "VerifiablePresentation").claim("verifiableCredential", List.of(Map.of(
                        "type", "EnvelopedVerifiableCredential", "id", "data:application/vc+jwt," + credential)));
        return sign(vp.build(), holder, HOLDER_KEY);
    }

    private static String sign(JWTClaimsSet claims, KeyPair key, String keyId) throws Exception {
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(keyId).build(), claims);
        jwt.sign(new RSASSASigner(key.getPrivate()));
        return jwt.serialize();
    }

    private static void await(long deadline) {
        for (long remaining; (remaining = deadline - System.nanoTime()) > 0; ) {
            LockSupport.parkNanos(remaining);
        }
    }

    private static void require(boolean condition, String description) {
        if (!condition) {
            throw new AssertionError(description);
        }
    }
}
