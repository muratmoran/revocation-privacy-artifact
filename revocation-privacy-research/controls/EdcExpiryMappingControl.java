import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.nimbusds.jwt.SignedJWT;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.revocation.bitstringstatuslist.BitstringStatusListCredential;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Exercises the pinned EDC status-list model with the study's JWT fixture. */
public class EdcExpiryMappingControl {
    public static void main(String[] args) throws Exception {
        var mapper = new ObjectMapper().registerModule(new JavaTimeModule())
                .enable(DeserializationFeature.ACCEPT_SINGLE_VALUE_AS_ARRAY)
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        var jwt = SignedJWT.parse(Files.readString(Path.of(args[0])).strip());
        var vc = jwt.getJWTClaimsSet().getJSONObjectClaim("vc");
        var expected = Instant.parse((String) vc.get("validUntil"));

        var fromValidUntil = readExpiry(mapper, vc);
        requireEquals(expected, fromValidUntil, "VCDM 2.0 validUntil");

        var legacy = new LinkedHashMap<>(vc);
        legacy.put("expirationDate", legacy.remove("validUntil"));
        var fromExpirationDate = readExpiry(mapper, legacy);
        requireEquals(expected, fromExpirationDate, "VCDM 1.1 expirationDate");

        var noValidityEnd = new LinkedHashMap<>(vc);
        noValidityEnd.remove("validUntil");
        requireEquals(null, readExpiry(mapper, noValidityEnd), "omitted validity end");
        System.out.println(mapper.writeValueAsString(Map.of(
                "result", "pass",
                "validUntil_maps_to", fromValidUntil.toString(),
                "expirationDate_maps_to", fromExpirationDate.toString(),
                "missing_expiration_yields_null", true,
                "scope", "EDC model mapping of the nested VC, without cache or HTTP execution")));
    }

    private static Instant readExpiry(ObjectMapper mapper, Map<String, Object> vc) {
        return mapper.convertValue(vc, BitstringStatusListCredential.class).getExpirationDate();
    }

    private static void requireEquals(Object expected, Object actual, String field) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(field + " expected " + expected + ", got " + actual);
        }
    }
}
