import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import okhttp3.MediaType;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Runs EDC's native presentation proof, key parser, Web DID and DID registry code. */
public class EdcDidRegistryControl {
    private static final String DID = "did:web:issuer.fixture.invalid";
    private static final String ISSUER_KEY = DID + "#issuer";
    private static final String DID_URL = "https://issuer.fixture.invalid/.well-known/did.json";
    private static final String HOLDER_KEY = "did:example:holder#local";
    private static final long CACHE_MS = 60_000;

    public static void main(String[] args) throws Exception {
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var issuer = keyGenerator.generateKeyPair();
        var holder = keyGenerator.generateKeyPair();
        var mapper = new ObjectMapper();
        var didDocument = mapper.writeValueAsString(Map.of(
                "id", DID, "@context", List.of("https://www.w3.org/ns/did/v1"),
                "verificationMethod", List.of(Map.of("id", ISSUER_KEY, "controller", DID,
                        "type", "JsonWebKey2020", "publicKeyJwk",
                        new RSAKey.Builder((RSAPublicKey) issuer.getPublic()).build().toJSONObject()))));
        var reads = new AtomicInteger();
        var clock = new FixtureClock(new AtomicReference<>(Instant.now()), ZoneOffset.UTC);
        var monitor = new ConsoleMonitor();
        var registry = new DidResolverRegistryImpl(clock, CACHE_MS);
        registry.register(new WebDidResolver(fixtureClient(didDocument, reads), true, mapper, monitor));
        var parsers = new KeyParserRegistryImpl();
        parsers.register(new JwkParser(mapper, monitor));
        var webKeys = new DidPublicKeyResolverImpl(parsers, registry);
        var verifier = new Vcdm20JosePresentationVerifier(new TokenValidationServiceImpl(),
                key -> HOLDER_KEY.equals(key) ? Result.success(holder.getPublic()) : webKeys.resolveKey(key));
        var context = VerifierContext.Builder.newInstance().verifier(verifier).build();

        var observations = new ArrayList<Map<String, Object>>();
        check(context, reads, observations, "cold-status", presentation(issuer, holder, "cold", true), 1);
        check(context, reads, observations, "warm-no-status", presentation(issuer, holder, "warm", false), 1);
        clock.now().set(Instant.now().plusMillis(CACHE_MS + 1_000));
        require(reads.get() == 1, "unexpected DID read while idle");
        check(context, reads, observations, "expired-no-status", presentation(issuer, holder, "expired", false), 2);
        System.out.println(mapper.writeValueAsString(Map.of(
                "result", "pass", "cache_validity_ms", CACHE_MS, "issuer_document_url", DID_URL,
                "observations", observations, "transport", "in-memory EdcHttpClient response",
                "scope", "VCDM 2.0 JOSE presentation and embedded credential signature verification")));
    }

    private static EdcHttpClient fixtureClient(String document, AtomicInteger reads) {
        return (EdcHttpClient) Proxy.newProxyInstance(EdcHttpClient.class.getClassLoader(),
                new Class<?>[]{EdcHttpClient.class}, (ignored, method, args) -> {
                    require(method.getName().equals("execute") && args.length == 1, "unexpected HTTP client call");
                    var request = (Request) args[0];
                    require(request.method().equals("GET") && request.url().toString().equals(DID_URL), "unexpected fixture request");
                    reads.incrementAndGet();
                    return new Response.Builder().request(request).protocol(Protocol.HTTP_1_1)
                            .code(200).message("OK")
                            .body(ResponseBody.create(document, MediaType.get("application/json"))).build();
                });
    }

    private static String presentation(KeyPair issuer, KeyPair holder, String id, boolean hasStatus) throws Exception {
        var vc = new JWTClaimsSet.Builder().issuer(DID).jwtID("urn:example:credential:" + id)
                .claim("type", List.of("VerifiableCredential"))
                .claim("credentialSubject", Map.of("id", "did:example:holder"));
        if (hasStatus) {
            vc.claim("credentialStatus", Map.of("type", "BitstringStatusListEntry", "statusPurpose", "revocation",
                    "statusListIndex", "0", "statusListCredential", "https://status.fixture.invalid/list"));
        }
        var credential = sign(vc.build(), issuer, ISSUER_KEY);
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

    private static void check(VerifierContext context, AtomicInteger reads, List<Map<String, Object>> observations,
                              String label, String presentation, int expectedReads) {
        var result = context.verify(presentation);
        require(result.succeeded(), label + ": " + result.getFailureDetail());
        require(reads.get() == expectedReads, label + " unexpected issuer document count " + reads.get());
        observations.add(Map.of("fixture", label, "cumulative_did_reads", reads.get()));
    }

    private static void require(boolean condition, String description) {
        if (!condition) {
            throw new AssertionError(description);
        }
    }

    private static final class FixtureClock extends Clock {
        private final AtomicReference<Instant> now;
        private final ZoneId zone;

        private FixtureClock(AtomicReference<Instant> now, ZoneId zone) {
            this.now = now;
            this.zone = zone;
        }

        private AtomicReference<Instant> now() {
            return now;
        }

        @Override public Instant instant() { return now.get(); }
        @Override public ZoneId getZone() { return zone; }
        @Override public Clock withZone(ZoneId zone) { return new FixtureClock(now, zone); }
    }
}
