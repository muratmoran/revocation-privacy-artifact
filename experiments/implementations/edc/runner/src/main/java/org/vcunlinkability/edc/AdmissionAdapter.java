package org.vcunlinkability.edc;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.failsafe.RetryPolicy;
import okhttp3.OkHttpClient;
import org.eclipse.edc.http.client.EdcHttpClientImpl;
import org.eclipse.edc.iam.decentralizedclaims.service.verification.MultiFormatPresentationVerifier;
import org.eclipse.edc.iam.decentralizedclaims.transform.to.JwtToVerifiableCredentialTransformer;
import org.eclipse.edc.iam.decentralizedclaims.transform.to.JwtToVerifiablePresentationTransformer;
import org.eclipse.edc.iam.did.spi.resolution.DidPublicKeyResolver;
import org.eclipse.edc.iam.verifiablecredentials.VerifiableCredentialValidationServiceImpl;
import org.eclipse.edc.iam.verifiablecredentials.revocation.RevocationServiceRegistryImpl;
import org.eclipse.edc.iam.verifiablecredentials.revocation.bitstring.BitstringStatusListRevocationService;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.CredentialFormat;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.CredentialStatus;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.Issuer;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.VerifiablePresentation;
import org.eclipse.edc.iam.verifiablecredentials.spi.model.VerifiablePresentationContainer;
import org.eclipse.edc.iam.verifiablecredentials.spi.validation.TrustedIssuerRegistry;
import org.eclipse.edc.json.JacksonTypeManager;
import org.eclipse.edc.spi.monitor.ConsoleMonitor;
import org.eclipse.edc.spi.result.Result;
import org.eclipse.edc.token.TokenValidationServiceImpl;
import org.eclipse.edc.transform.TypeTransformerRegistryImpl;
import org.eclipse.edc.verifiablecredentials.jwt.Vcdm20JosePresentationVerifier;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.GeneralSecurityException;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

public final class AdmissionAdapter {
    private static final String IMPLEMENTATION = "eclipse-edc";
    private static final String UPSTREAM_COMMIT = "311eb8621ea1a0c7b71fb18d978f73ab8fc412d6";
    private static final String STATUS_TYPE = "BitstringStatusListEntry";
    private static final String STATUS_MEDIA_TYPE = "application/vc+jwt";
    private static final String RUN_ID_HEADER = "X-VCU-Run-Id";
    private static final String TRIAL_ID_HEADER = "X-VCU-Trial-Id";
    private static final String TRIAL_KIND_HEADER = "X-VCU-Trial-Kind";
    private static final int MAX_INPUT_BYTES = 10 * 1024 * 1024;

    private final ObjectMapper mapper;
    private final BitstringStatusListRevocationService revocationService;
    private final VerifiableCredentialValidationServiceImpl presentationValidationService;
    private final TypeTransformerRegistryImpl transformerRegistry;
    private final AtomicLong keyResolutionCount;
    private final String acceptedKeyId;
    private final String acceptedIssuer;

    private AdmissionAdapter() throws Exception {
        mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        keyResolutionCount = new AtomicLong();
        acceptedKeyId = requiredEnvironment("EDC_STATUS_KEY_ID");
        var fragment = acceptedKeyId.indexOf('#');
        acceptedIssuer = fragment >= 0 ? acceptedKeyId.substring(0, fragment) : acceptedKeyId;
        var publicKey = readPublicKey(Path.of(requiredEnvironment("EDC_STATUS_PUBLIC_KEY_PEM")));

        DidPublicKeyResolver resolver = keyId -> {
            keyResolutionCount.incrementAndGet();
            if (!acceptedKeyId.equals(keyId)) {
                return Result.failure("Untrusted controlled-fixture key id: " + keyId);
            }
            return Result.success(publicKey);
        };

        var monitor = new ConsoleMonitor();
        var httpClient = new EdcHttpClientImpl(
                new OkHttpClient(),
                RetryPolicy.ofDefaults(),
                monitor
        );
        var cacheValidity = environmentLong("EDC_REVOCATION_CACHE_MS", 15 * 60 * 1000L);
        var tokenValidationService = new TokenValidationServiceImpl();
        revocationService = new BitstringStatusListRevocationService(
                mapper,
                cacheValidity,
                List.of(STATUS_MEDIA_TYPE),
                httpClient,
                tokenValidationService,
                resolver
        );

        var revocationRegistry = new RevocationServiceRegistryImpl(monitor);
        revocationRegistry.addService(STATUS_TYPE, revocationService);

        var typeManager = new JacksonTypeManager();
        transformerRegistry = new TypeTransformerRegistryImpl();
        transformerRegistry.register(new JwtToVerifiableCredentialTransformer(monitor));
        // The admitted VCDM 2.0 control contains only JWT-enveloped credentials,
        // so the transformer's JSON-LD branch is deliberately not used.
        transformerRegistry.register(new JwtToVerifiablePresentationTransformer(
                monitor, typeManager, "vc-unlinkability-jsonld-unused", null));

        var presentationVerifier = new MultiFormatPresentationVerifier(
                new Vcdm20JosePresentationVerifier(tokenValidationService, resolver));
        TrustedIssuerRegistry trustedIssuerRegistry = new TrustedIssuerRegistry() {
            @Override
            public void register(Issuer issuer, String credentialType) {
                throw new UnsupportedOperationException("The controlled registry is immutable");
            }

            @Override
            public Set<String> getSupportedTypes(Issuer issuer) {
                return acceptedIssuer.equals(issuer.id()) ? Set.of(WILDCARD) : Set.of();
            }
        };
        presentationValidationService = new VerifiableCredentialValidationServiceImpl(
                presentationVerifier,
                trustedIssuerRegistry,
                revocationRegistry,
                Clock.systemUTC(),
                typeManager.getMapper()
        );
    }

    public static void main(String[] args) throws Exception {
        var adapter = new AdmissionAdapter();
        adapter.start();
    }

    private void start() throws IOException {
        var host = environment("EDC_ADAPTER_HOST", "127.0.0.1");
        var port = Math.toIntExact(environmentLong("EDC_ADAPTER_PORT", 17005));
        var server = HttpServer.create(new InetSocketAddress(host, port), 0);

        server.createContext("/health", exchange -> {
            if (!"GET".equals(exchange.getRequestMethod())) {
                respond(exchange, 405, error("method_not_allowed", "Use GET for /health"));
                return;
            }
            var body = baseResponse();
            body.put("status", "ready");
            body.put("native_component", BitstringStatusListRevocationService.class.getName());
            body.put("accepted_content_type", STATUS_MEDIA_TYPE);
            body.put("signature_verification_configured", true);
            body.put("presentation_promotion", "available-for-control");
            respond(exchange, 200, body);
        });

        server.createContext("/verify/component", exchange -> {
            if (!"POST".equals(exchange.getRequestMethod())) {
                respond(exchange, 405, error("method_not_allowed", "Use POST for /verify/component"));
                return;
            }
            var input = readBody(exchange);
            if (input == null) {
                return;
            }
            final Correlation correlation;
            try {
                correlation = readCorrelation(exchange);
            } catch (IllegalArgumentException error) {
                respond(exchange, 422, error("invalid_correlation_metadata", error.getMessage()));
                return;
            }
            var evaluation = evaluateComponent(input);
            attachCorrelation(evaluation.body(), correlation);
            respond(exchange, evaluation.httpStatus(), evaluation.body());
        });

        server.createContext("/verify/presentation", exchange -> {
            if (!"POST".equals(exchange.getRequestMethod())) {
                respond(exchange, 405, error("method_not_allowed", "Use POST for /verify/presentation"));
                return;
            }
            var input = readBody(exchange);
            if (input == null) {
                return;
            }
            final Correlation correlation;
            try {
                correlation = readCorrelation(exchange);
            } catch (IllegalArgumentException error) {
                respond(exchange, 422, error("invalid_correlation_metadata", error.getMessage()));
                return;
            }
            final Evaluation evaluation;
            try {
                evaluation = evaluatePresentation(input);
            } catch (RuntimeException error) {
                var body = error("native_presentation_exception", error.getMessage());
                body.put("error_type", error.getClass().getName());
                respond(exchange, 500, body);
                return;
            }
            attachCorrelation(evaluation.body(), correlation);
            respond(exchange, evaluation.httpStatus(), evaluation.body());
        });

        server.setExecutor(Executors.newFixedThreadPool(4, runnable -> {
            var thread = new Thread(runnable, "edc-admission-adapter");
            thread.setDaemon(false);
            return thread;
        }));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> server.stop(0)));
        server.start();
    }

    private Evaluation evaluateComponent(byte[] bytes) {
        final JsonNode root;
        try {
            root = mapper.readTree(bytes);
        } catch (Exception error) {
            return new Evaluation(422, error("fixture_parse", error.getMessage()));
        }

        var statusNode = root.has("credentialStatus") ? root.get("credentialStatus") : root;
        if (statusNode == null || !statusNode.isObject()) {
            return new Evaluation(422, error("fixture_shape", "Expected a credentialStatus JSON object"));
        }

        try {
            var id = requiredText(statusNode, "id");
            var type = requiredText(statusNode, "type");
            if (!STATUS_TYPE.equals(type)) {
                return new Evaluation(422, error("unsupported_status_type", "Expected " + STATUS_TYPE + " but found " + type));
            }
            Map<String, Object> properties = mapper.convertValue(statusNode, new TypeReference<>() { });
            properties.remove("id");
            properties.remove("type");
            var credentialStatus = new CredentialStatus(id, type, properties);

            var before = keyResolutionCount.get();
            var result = revocationService.checkValidity(credentialStatus);
            var resolutions = keyResolutionCount.get() - before;
            var body = baseResponse();
            body.put("decision", result.succeeded() ? "accept" : "reject");
            body.put("completed", true);
            body.put("native_component", BitstringStatusListRevocationService.class.getName());
            body.put("native_success", result.succeeded());
            body.put("native_detail", result.succeeded() ? "" : result.getFailureDetail());
            body.put("status_type", type);
            body.put("status_media_type", STATUS_MEDIA_TYPE);
            body.put("signature_verification_configured", true);
            body.put("public_key_resolutions", resolutions);
            body.put("adapter_fetches_status_resources", false);
            return new Evaluation(200, body);
        } catch (Exception error) {
            var body = error("native_component_error", error.getMessage());
            body.put("error_type", error.getClass().getName());
            return new Evaluation(502, body);
        }
    }

    private Evaluation evaluatePresentation(byte[] bytes) {
        final JsonNode root;
        try {
            root = mapper.readTree(bytes);
        } catch (Exception error) {
            return new Evaluation(422, error("fixture_parse", error.getMessage()));
        }

        var rawPresentation = root.path("presentation").asText("");
        var audience = root.path("audience").asText("");
        if (rawPresentation.isBlank() || audience.isBlank()) {
            return new Evaluation(422, error("fixture_shape", "Expected non-empty presentation and audience strings"));
        }

        var transformed = transformerRegistry.transform(rawPresentation, VerifiablePresentation.class);
        if (transformed.failed()) {
            var body = error("native_presentation_transform", transformed.getFailureDetail());
            body.put("native_transformer", JwtToVerifiablePresentationTransformer.class.getName());
            return new Evaluation(422, body);
        }

        var container = new VerifiablePresentationContainer(
                rawPresentation,
                CredentialFormat.VC2_0_JOSE,
                transformed.getContent()
        );
        var before = keyResolutionCount.get();
        var result = presentationValidationService.validate(List.of(container), audience, List.of());
        var resolutions = keyResolutionCount.get() - before;
        var body = baseResponse();
        body.put("decision", result.succeeded() ? "accept" : "reject");
        body.put("completed", true);
        body.put("native_success", result.succeeded());
        body.put("native_detail", result.succeeded() ? "" : result.getFailureDetail());
        body.put("native_presentation_service", VerifiableCredentialValidationServiceImpl.class.getName());
        body.put("native_presentation_verifier", Vcdm20JosePresentationVerifier.class.getName());
        body.put("native_presentation_transformer", JwtToVerifiablePresentationTransformer.class.getName());
        body.put("native_status_component", BitstringStatusListRevocationService.class.getName());
        body.put("presentation_format", CredentialFormat.VC2_0_JOSE.name());
        body.put("audience_supplied", audience);
        body.put("audience_binding_enforced_by_vcdm20_jose_verifier", false);
        body.put("verification_key_resolutions", resolutions);
        body.put("adapter_fetches_status_resources", false);
        return new Evaluation(200, body);
    }

    private byte[] readBody(HttpExchange exchange) throws IOException {
        var bytes = exchange.getRequestBody().readNBytes(MAX_INPUT_BYTES + 1);
        if (bytes.length == 0) {
            respond(exchange, 400, error("empty_fixture", "The request body is empty"));
            return null;
        }
        if (bytes.length > MAX_INPUT_BYTES) {
            respond(exchange, 413, error("fixture_too_large", "Fixture exceeds " + MAX_INPUT_BYTES + " bytes"));
            return null;
        }
        return bytes;
    }

    private ObjectNode baseResponse() {
        var body = mapper.createObjectNode();
        body.put("schema", "vc-unlinkability.adapter-decision/v1");
        body.put("implementation", IMPLEMENTATION);
        body.put("upstream_commit", UPSTREAM_COMMIT);
        return body;
    }

    private ObjectNode error(String kind, String message) {
        var body = baseResponse();
        body.put("decision", "error");
        body.put("completed", false);
        body.put("error_kind", kind);
        body.put("error_message", message == null ? "" : message);
        return body;
    }

    private Correlation readCorrelation(HttpExchange exchange) {
        var runId = exchange.getRequestHeaders().getFirst(RUN_ID_HEADER);
        var trialId = exchange.getRequestHeaders().getFirst(TRIAL_ID_HEADER);
        var trialKind = exchange.getRequestHeaders().getFirst(TRIAL_KIND_HEADER);
        var supplied = (runId != null && !runId.isBlank() ? 1 : 0)
                + (trialId != null && !trialId.isBlank() ? 1 : 0)
                + (trialKind != null && !trialKind.isBlank() ? 1 : 0);
        if (supplied == 0) {
            return new Correlation(null, null, null, null);
        }
        if (supplied != 3) {
            throw new IllegalArgumentException("Run ID, trial ID, and trial kind must be supplied together");
        }
        try {
            UUID.fromString(runId);
            UUID.fromString(trialId);
        } catch (IllegalArgumentException error) {
            throw new IllegalArgumentException("Run ID and trial ID must be canonical UUID strings");
        }
        if (!trialKind.matches("[a-z][a-z0-9-]{0,47}")) {
            throw new IllegalArgumentException("Trial kind must match [a-z][a-z0-9-]{0,47}");
        }
        return new Correlation(runId, trialId, trialKind, Instant.now().toString());
    }

    private void attachCorrelation(ObjectNode body, Correlation correlation) {
        body.put("correlation_provided", correlation.runId() != null);
        if (correlation.runId() != null) {
            var node = body.putObject("correlation");
            node.put("run_id", correlation.runId());
            node.put("trial_id", correlation.trialId());
            node.put("trial_kind", correlation.trialKind());
            node.put("received_at", correlation.receivedAt());
            node.put("forwarded_to_status_origin", false);
        }
    }

    private void respond(HttpExchange exchange, int status, ObjectNode body) throws IOException {
        var encoded = mapper.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, encoded.length);
        try (var output = exchange.getResponseBody()) {
            output.write(encoded);
        }
    }

    private static PublicKey readPublicKey(Path path) throws Exception {
        var pem = Files.readString(path, StandardCharsets.US_ASCII)
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        var encoded = Base64.getDecoder().decode(pem);
        var specification = new X509EncodedKeySpec(encoded);
        GeneralSecurityException lastError = null;
        for (var algorithm : List.of("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(algorithm).generatePublic(specification);
            } catch (GeneralSecurityException error) {
                lastError = error;
            }
        }
        throw new GeneralSecurityException("Controlled issuer key is neither RSA nor EC", lastError);
    }

    private static String requiredText(JsonNode node, String field) {
        var value = node.get(field);
        if (value == null || !value.isTextual() || value.textValue().isBlank()) {
            throw new IllegalArgumentException("Missing non-empty string field: " + field);
        }
        return value.textValue();
    }

    private static String requiredEnvironment(String name) {
        var value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Missing required environment variable: " + name);
        }
        return value;
    }

    private static String environment(String name, String defaultValue) {
        var value = System.getenv(name);
        return value == null || value.isBlank() ? defaultValue : value;
    }

    private static long environmentLong(String name, long defaultValue) {
        var value = System.getenv(name);
        return value == null || value.isBlank() ? defaultValue : Long.parseLong(value);
    }

    private record Evaluation(int httpStatus, ObjectNode body) { }

    private record Correlation(String runId, String trialId, String trialKind, String receivedAt) { }
}
