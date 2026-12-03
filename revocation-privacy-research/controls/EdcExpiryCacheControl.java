import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import okhttp3.MediaType;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.eclipse.edc.http.spi.EdcHttpClient;
import org.eclipse.edc.iam.verifiablecredentials.revocation.bitstring.BitstringStatusListRevocationService;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.CredentialStatus;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.revocation.BitString;
import org.eclipse.edc.spi.result.Result;
import org.eclipse.edc.token.TokenValidationServiceImpl;

import java.lang.reflect.Proxy;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** Tests the native EDC status-check method with signed, in-memory responses. */
public class EdcExpiryCacheControl {
    private static final String URL = "https://fixture.invalid/status";
    private static final String MEDIA = "application/vc+jwt";
    private static final String ISSUER = "did:example:fixture";
    private static final String KEY_ID = ISSUER + "#signing-key";
    private static final long CACHE_MS = 60_000;
    private static final long NEAR_SECONDS = 3;
    private static final long FAR_SECONDS = 600;
    private static final CredentialStatus STATUS = new CredentialStatus(URL + "#0", "BitstringStatusListEntry",
            Map.of("statusListCredential", URL, "statusListIndex", "0", "statusPurpose", "revocation"));

    public static void main(String[] args) throws Exception {
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var keyPair = keyGenerator.generateKeyPair();
        var signer = new RSASSASigner(keyPair.getPrivate());
        var mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        var emptyList = BitString.Builder.newInstance().size(131_072).build();
        var encoded = BitString.Writer.newInstance().encoder(Base64.getUrlEncoder().withoutPadding())
                .writeMultibase(emptyList).getContent();

        var nearSource = new FixtureResponses();
        var farSource = new FixtureResponses();
        var checks = new TokenValidationServiceImpl();
        var near = new BitstringStatusListRevocationService(mapper, CACHE_MS, List.of(MEDIA), nearSource.client(), checks,
                keyId -> KEY_ID.equals(keyId) ? Result.success(keyPair.getPublic()) : Result.failure("Unexpected fixture key"));
        var far = new BitstringStatusListRevocationService(mapper, CACHE_MS, List.of(MEDIA), farSource.client(), checks,
                keyId -> KEY_ID.equals(keyId) ? Result.success(keyPair.getPublic()) : Result.failure("Unexpected fixture key"));

        var start = Instant.now();
        var nearEnd = start.plusSeconds(NEAR_SECONDS);
        var farEnd = start.plusSeconds(FAR_SECONDS);
        nearSource.jwt = sign(signer, encoded, start, nearEnd);
        farSource.jwt = sign(signer, encoded, start, farEnd);
        check(near, nearSource, 1, "near initial");
        check(far, farSource, 1, "far initial");

        var fresh = sign(signer, encoded, start, farEnd.plusSeconds(FAR_SECONDS));
        nearSource.jwt = fresh;
        farSource.jwt = fresh;
        check(near, nearSource, 1, "near warm");
        check(far, farSource, 1, "far warm");
        require(Instant.now().isBefore(nearEnd), "warm checks crossed signed boundary");

        Thread.sleep(Duration.between(Instant.now(), nearEnd).plusMillis(100));
        require(Instant.now().isAfter(nearEnd) && Instant.now().isBefore(start.plusMillis(CACHE_MS)),
                "post-boundary checks must run within the verifier cache lifetime");
        require(nearSource.reads == 1 && farSource.reads == 1, "reads during idle interval");
        check(near, nearSource, 2, "near after signed validity end");
        check(far, farSource, 1, "far after earlier signed validity end");
        check(near, nearSource, 2, "near warm after refresh");

        System.out.println(mapper.writeValueAsString(Map.of(
                "result", "pass", "verifier_cache_ms", CACHE_MS, "signed_field", "vc.validUntil",
                "near_initial_validity_seconds", NEAR_SECONDS, "far_initial_validity_seconds", FAR_SECONDS,
                "reads_before_boundary", Map.of("near", 1, "far", 1),
                "reads_after_boundary", Map.of("near", nearSource.reads, "far", farSource.reads),
                "status_checks_succeeded", 7, "transport", "in-memory EdcHttpClient responses")));
    }

    private static String sign(RSASSASigner signer, String encoded, Instant start, Instant end) throws Exception {
        var vc = Map.of("@context", List.of("https://www.w3.org/ns/credentials/v2"), "id", URL,
                "type", List.of("VerifiableCredential", "BitstringStatusListCredential"), "issuer", ISSUER,
                "validFrom", start.minusSeconds(5).toString(), "validUntil", end.toString(),
                "credentialSubject", Map.of("id", URL + "#list", "type", "BitstringStatusList",
                        "statusPurpose", "revocation", "encodedList", encoded));
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY_ID).type(new JOSEObjectType("vc+jwt"))
                .contentType("vc").build();
        var jwt = new SignedJWT(header, new JWTClaimsSet.Builder().issuer(ISSUER).claim("vc", vc).build());
        jwt.sign(signer);
        return jwt.serialize();
    }

    private static void check(BitstringStatusListRevocationService service, FixtureResponses source, int reads, String label) {
        var result = service.checkValidity(STATUS);
        require(result.succeeded(), label + ": " + result.getFailureDetail());
        require(source.reads == reads, label + ": expected " + reads + " reads, received " + source.reads);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static class FixtureResponses {
        private String jwt;
        private int reads;

        EdcHttpClient client() {
            return (EdcHttpClient) Proxy.newProxyInstance(EdcHttpClient.class.getClassLoader(),
                    new Class<?>[]{EdcHttpClient.class}, (ignored, method, args) -> {
                        require(method.getName().equals("execute") && args.length == 1, "unexpected HTTP client method");
                        var request = (Request) args[0];
                        require(request.method().equals("GET") && request.url().toString().equals(URL)
                                && MEDIA.equals(request.header("Accept")), "unexpected fixture request");
                        reads++;
                        return new Response.Builder().request(request).protocol(Protocol.HTTP_1_1)
                                .code(200).message("OK").body(ResponseBody.create(jwt, MediaType.get(MEDIA))).build();
                    });
        }
    }
}
