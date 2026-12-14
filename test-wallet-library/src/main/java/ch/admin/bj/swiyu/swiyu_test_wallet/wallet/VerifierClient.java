package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.verifier.model.DcqlQueryDto;
import ch.admin.bj.swiyu.gen.verifier.model.JsonWebKey;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.SwiyuApiVersionConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.exceptions.WalletEncryptionException;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JWESupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.WalletJwe;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.google.gson.Gson;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.util.*;

import static ch.admin.bj.swiyu.swiyu_test_wallet.wallet.Wallet.*;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the Wallet says to a Verifier (OID4VP 1.0): fetching the Request Object, resolving its DCQL query, and sending the
 * Authorization Response (`vp_token`, `direct_post` or `direct_post.jwt`) or an error.
 * It reads the wallet's current settings (profile, service location, trust configuration) on every call.
 */
final class VerifierClient {

    private final Wallet wallet;

    private static final VerificationQueryResolver VERIFICATION_QUERY_RESOLVER = new VerificationQueryResolver();

    private final ObjectMapper objectMapper = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    VerifierClient(final Wallet wallet) {
        this.wallet = wallet;
    }

    VerificationRequestObject getVerificationDetails(String verificationDeeplink) {
        final var parameters = PathSupport.splitQuery(URI.create(verificationDeeplink));
        final String requestUri = parameters.get("request_uri");
        if (requestUri == null || requestUri.isBlank()) {
            throw new IllegalArgumentException("A request_uri is required for online Swiss verification");
        }

        var verificationUrl =
                wallet.getVerifierContext().getContextualizedUri(
                        PathSupport.toUri(requestUri)
                );

        ResponseEntity<String> response = wallet.getRestClient().get()
                .uri(verificationUrl)
                .header(
                        HttpHeaders.ACCEPT,
                        "application/oauth-authz-req+jwt, application/json"
                )
                .retrieve()
                .toEntity(String.class);

        MediaType contentType = response.getHeaders().getContentType();
        String body = response.getBody();

        assertThat(body).isNotNull();

        if (MediaType.valueOf("application/oauth-authz-req+jwt").includes(contentType)) {
            return new VerificationRequestObject.Signed(body);
        }

        try {
            final ObjectMapper mapper = JsonMapper.builder()
                    .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                    .build();
            final RequestObject requestObject =
                    mapper.readValue(body, RequestObject.class);
            return new VerificationRequestObject.Unsigned(requestObject);
        } catch (JacksonException e) {
            throw new IllegalStateException("Failed to parse unsigned request object", e);
        }
    }
    /** Normal Swiss online requests are signed and their identity is established independently of the key in the JWT. */
    VerifiedVerificationRequest getVerifiedVerificationRequest(String deeplink, TrustedWalletSigner signer) {
        if (!(getVerificationDetails(deeplink) instanceof VerificationRequestObject.Signed document)) {
            throw new IllegalStateException("Swiss online verification requires a signed Request Object");
        }
        final var signed = signer.verify(document.jwt(), "oauth-authz-req+jwt", "swiss-profile-verification:1.0.0");
        final var payload = objectMapper.readTree(signed.getPayload().toString());
        final var outerClientId = PathSupport.splitQuery(URI.create(deeplink)).get("client_id");
        validateClientIdentifier(payload.path("client_id").asString(), outerClientId, signer);
        if (!hasExpectedAudience(payload.path("aud"))) {
            throw new IllegalStateException("Unexpected Request Object audience");
        }
        validateSwissRequestParameters(payload);
        final RequestObject request = objectMapper.treeToValue(payload, RequestObject.class);
        return new VerifiedVerificationRequest(request, payload.path("dcql_query"),
                payload.has("iat") ? payload.path("iat").asLong() : null,
                payload.has("exp") ? payload.path("exp").asLong() : null);
    }

    private static void validateClientIdentifier(String clientId, String outerClientId, TrustedWalletSigner signer) {
        if (!clientId.equals(outerClientId)
                || !(clientId.equals("decentralized_identifier:" + signer.did()) || clientId.equals(signer.did()))) {
            throw new IllegalStateException("Request Object client identifier does not match the trusted verifier");
        }
    }

    private static boolean hasExpectedAudience(JsonNode audience) {
        final String expected = "https://self-issued.me/v2";
        if (audience.isArray()) {
            return audience.size() == 1 && expected.equals(audience.get(0).asString());
        }
        return expected.equals(audience.asString());
    }

    private static void validateSwissRequestParameters(JsonNode payload) {
        final var metadata = payload.path("client_metadata");
        if (!"vp_token".equals(payload.path("response_type").asString())
                || !"direct_post.jwt".equals(payload.path("response_mode").asString())
                || payload.path("nonce").asString().isBlank()
                || payload.path("response_uri").asString().isBlank()
                || metadata.path("jwks").path("keys").isEmpty()
                || metadata.path("encrypted_response_enc_values_supported").isEmpty()) {
            throw new IllegalStateException("Request Object is missing required Swiss verification parameters");
        }
    }

    private RequestObject readSignedRequestObject(String jwt) {
        try {
            final String[] parts = JwtSupport.parts(jwt);

            byte[] payload = Base64.getUrlDecoder().decode(parts[1]);

            return objectMapper.readValue(payload, RequestObject.class);
        } catch (JacksonException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Unable to read signed request object", e);
        }
    }
    RequestObject getVerificationRequestObject(String verificationDeeplink) {
        VerificationRequestObject request = getVerificationDetails(verificationDeeplink);
        return readSignedRequestObject(((VerificationRequestObject.Signed) request).jwt());
    }
    String getVerificationDetailSigned(String verificationDeeplink) {
        VerificationRequestObject request = getVerificationDetails(verificationDeeplink);
        return ((VerificationRequestObject.Signed) request).jwt();
    }
    Optional<URI> respondToVerification(RequestObject requestObject, String token) {
        final ResponseEntity<String> response = respondToVerificationWithVpTokens(requestObject, List.of(token));

        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        return readRedirectUri(response);
    }
    ResponseEntity<String> respondToVerificationWithVpTokens(
            final RequestObject requestObject,
            final List<String> tokens
    ) {
        final String tokenId = resolveVerificationQuery(requestObject)
                .getCredentials()
                .getFirst()
                .getId();
        final Map<String, Object> vpToken = Map.of(tokenId, tokens);

        final MultiValueMap<String, Object> formData = new LinkedMultiValueMap<>();

        if (wallet.getProfile().encryption()) {
            formData.add("response", buildEncryptedResponse(requestObject, vpToken));
        } else {
            formData.add(VP_TOKEN, new Gson().toJson(vpToken));

            if (requestObject.getState() != null) {
                formData.add(STATE, requestObject.getState());
            }
        }

        return postVerificationResponse(requestObject, formData);
    }

    /** The normal verified Swiss request path always uses the advertised encrypted response mode. */
    ResponseEntity<String> respondToVerifiedRequest(VerifiedVerificationRequest verified, String presentation) {
        final var query = verified.dcqlQuery().path("credentials");
        if (query.size() != 1 || query.get(0).path("id").asString().isBlank()) {
            throw new IllegalStateException("A single direct DCQL credential query is required");
        }
        final var request = verified.request();
        final Map<String, Object> vpToken = Map.of(query.get(0).path("id").asString(), List.of(presentation));
        final MultiValueMap<String, Object> formData = new LinkedMultiValueMap<>();
        formData.add("response", WalletJwe.encryptForVerifier(
                serializeAuthorizationResponse(request, vpToken), request.getClientMetadata()));
        return postVerificationResponse(request, formData);
    }

    /**
     * Encrypts and posts a caller-supplied direct_post.jwt payload using the response key and algorithms
     * advertised by the Verifier. Intended for negative protocol tests that require a deliberately malformed
     * or oversized plaintext while preserving normal Wallet encryption behavior.
     */
    ResponseEntity<String> respondToVerificationWithEncryptedPayload(
            final RequestObject requestObject,
            final String payload
    ) {
        return postEncryptedVerificationResponse(
                requestObject,
                encryptVerificationResponsePayload(requestObject, payload)
        );
    }

    /**
     * Posts an already encrypted direct_post.jwt response through the normal Wallet transport path.
     */
    ResponseEntity<String> postEncryptedVerificationResponse(
            final RequestObject requestObject,
            final String encryptedPayload
    ) {
        if (!wallet.getProfile().encryption()) {
            throw new IllegalStateException("Wallet payload encryption must be enabled");
        }

        final MultiValueMap<String, Object> formData = new LinkedMultiValueMap<>();
        formData.add("response", encryptedPayload);
        return postVerificationResponse(requestObject, formData);
    }

    private ResponseEntity<String> postVerificationResponse(
            final RequestObject requestObject,
            final MultiValueMap<String, Object> formData
    ) {
        return wallet.getRestClient().post()
                .uri(wallet.getVerifierContext().getContextualizedUri(PathSupport.toUri(requestObject.getResponseUri())))
                .headers(headers -> {
                    headers.add(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE);
                    headers.add(SWIYU_API_VERSION_HEADER, SwiyuApiVersionConfig.V1.getValue());
                })
                .body(formData)
                .retrieve()
                .toEntity(String.class);
    }

    /**
     * Creates the JSON representation of a direct_post.jwt error response, including the request state.
     */
    String createVerificationErrorPayload(
            final RequestObject requestObject,
            final String error,
            final String errorDescription
    ) {
        final Map<String, Object> responsePayload = new LinkedHashMap<>();
        responsePayload.put("error", error);
        if (errorDescription != null) {
            responsePayload.put("error_description", errorDescription);
        }
        if (requestObject.getState() != null) {
            responsePayload.put(STATE, requestObject.getState());
        }

        try {
            return objectMapper.writeValueAsString(responsePayload);
        } catch (JacksonException ex) {
            throw new IllegalStateException("Failed to serialize verification error payload", ex);
        }
    }

    DcqlQueryDto resolveVerificationQuery(final RequestObject requestObject) {
        return VERIFICATION_QUERY_RESOLVER.resolve(requestObject, wallet.getTrustConfig());
    }
    Optional<URI> respondToVerificationWithError(
            final RequestObject requestObject,
            final String error,
            final String errorDescription
    ) {
        return respondToVerificationWithError(
                PathSupport.toUri(requestObject.getResponseUri()),
                requestObject.getState(),
                error,
                errorDescription
        );
    }
    Optional<URI> respondToVerificationWithError(
            final URI responseUri,
            final String state,
            final String error,
            final String errorDescription
    ) {
        final MultiValueMap<String, Object> formData = new LinkedMultiValueMap<>();
        formData.add("error", error);

        if (errorDescription != null) {
            formData.add("error_description", errorDescription);
        }

        if (state != null) {
            formData.add(STATE, state);
        }

        final ResponseEntity<String> response = wallet.getRestClient().post()
                .uri(wallet.getVerifierContext().getContextualizedUri(responseUri))
                .headers(headers -> {
                    headers.add(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE);
                    headers.add(SWIYU_API_VERSION_HEADER, SwiyuApiVersionConfig.V1.getValue());
                })
                .body(formData)
                .retrieve()
                .toEntity(String.class);

        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        return readRedirectUri(response);
    }
    private Optional<URI> readRedirectUri(ResponseEntity<String> response) {
        if (!hasRedirectBody(response)) {
            return Optional.empty();
        }

        assertThat(response.getHeaders().getContentType())
                .as("OID4VP Response Endpoint Content-Type")
                .isNotNull()
                .matches(MediaType.APPLICATION_JSON::isCompatibleWith);

        try {
            final JsonNode redirectUriNode = objectMapper.readTree(response.getBody()).get("redirect_uri");
            if (redirectUriNode == null || redirectUriNode.isNull()) {
                return Optional.empty();
            }

            final URI redirectUri = URI.create(redirectUriNode.asText());
            if (!redirectUri.isAbsolute()) {
                throw new IllegalArgumentException("redirect_uri must be an absolute URI");
            }
            return Optional.of(redirectUri);
        } catch (JacksonException e) {
            throw new IllegalArgumentException("Unable to process redirect_uri from verifier response", e);
        }
    }
    private boolean hasRedirectBody(final ResponseEntity<String> response) {
        return response.getStatusCode().value() == 200 && response.getBody() != null && !response.getBody().isBlank();
    }

    private String buildEncryptedResponse(final RequestObject requestObject, final Map<String, Object> payload) {
        try {
            return encryptVerificationResponsePayload(requestObject, serializeAuthorizationResponse(requestObject, payload));
        } catch (JacksonException | WalletEncryptionException e) {
            throw new WalletEncryptionException("Failed to build encrypted VP token response (JWE creation failed)", e);
        }
    }

    private String serializeAuthorizationResponse(RequestObject requestObject, Map<String, Object> payload) {
        final Map<String, Object> responsePayload = new LinkedHashMap<>();
        responsePayload.put(VP_TOKEN, payload);
        if (requestObject.getState() != null) {
            responsePayload.put(STATE, requestObject.getState());
        }
        return objectMapper.writeValueAsString(responsePayload);
    }

    // The protocol boundary wraps metadata and cryptographic failures with its stable diagnostic exception.
    @SuppressWarnings("PMD.AvoidCatchingGenericException")
    String encryptVerificationResponsePayload(final RequestObject requestObject, final String payload) {
        if (!wallet.getProfile().encryption()) {
            throw new IllegalStateException("Wallet payload encryption must be enabled");
        }

        try {
            final JsonWebKey jsonWebKey = requestObject.getClientMetadata()
                    .getJwks()
                    .getKeys()
                    .getFirst();
            return WalletJwe.encrypt(payload, JWESupport.toECKey(jsonWebKey));
        } catch (Exception e) {
            throw new WalletEncryptionException("Failed to encrypt VP token response (JWE creation failed)", e);
        }
    }

}
