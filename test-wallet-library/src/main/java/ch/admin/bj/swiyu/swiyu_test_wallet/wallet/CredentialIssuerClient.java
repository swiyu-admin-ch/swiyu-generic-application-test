package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.issuer.model.*;
import ch.admin.bj.swiyu.jweutil.JweDecryptionLimits;
import ch.admin.bj.swiyu.jweutil.JweUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.SwiyuApiVersionConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JWESupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.WalletJwe;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.jwk.JWK;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.wallet.Wallet.*;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the Wallet says to a Credential Issuer (OID4VCI 1.0): Credential Offer collection, Credential Issuer Metadata, Token
 * Request, Nonce Request, Credential Request, Deferred Credential Request, refresh, and the DPoP proofs that go with them.
 * It reads the wallet's current settings (profile, DPoP key, service location) on every call.
 */
// This protocol boundary coordinates typed metadata, tokens, request artifacts and credential responses.
@SuppressWarnings({"PMD.CouplingBetweenObjects", "PMD.CyclomaticComplexity"})
final class CredentialIssuerClient {

    private final Wallet wallet;

    CredentialIssuerClient(final Wallet wallet) {
        this.wallet = wallet;
    }

    WalletBatchEntry collectTransactionIdFromDeferredOffer(final URI issuerDeepLink) {
        final WalletBatchEntry walletBatchEntry = wallet.createWalletBatchEntry();
        return collectTransactionIdFromDeferredOffer(walletBatchEntry, issuerDeepLink);
    }
    WalletBatchEntry collectTransactionIdFromDeferredOffer(final WalletBatchEntry walletBatchEntry, final URI issuerDeepLink) {
        walletBatchEntry.receiveDeepLinkAndValidateIt(issuerDeepLink);
        walletBatchEntry.setIssuerWellKnownConfiguration(getIssuerWellKnownConfiguration(walletBatchEntry));
        walletBatchEntry.setIssuerMetadata(getIssuerWellKnownMetadata(walletBatchEntry));
        walletBatchEntry.setCredentialConfigurationSupported();

        if (wallet.getProfile().dpop()) {
            final String nonceInitial = collectDPoPNonce(walletBatchEntry);
            final String tokenDPoP = DPoPSupport.createDpopProofForToken(
                    walletBatchEntry.getIssuerTokenUri().toString(), nonceInitial, wallet.getDpopKeyPair(), wallet.getDpopPublicKey());
            walletBatchEntry.setToken(collectTokenWithDPoP(walletBatchEntry, tokenDPoP));
        } else {
            walletBatchEntry.setToken(collectToken(walletBatchEntry));
        }
        walletBatchEntry.generateHolderKeys();

        CredentialResponse deferredCredentialTransactionIdResponse = postCredentialRequestWithFreshProofs(walletBatchEntry);

        assertThat(deferredCredentialTransactionIdResponse)
                .isNotNull();

        var transactionIdNode = deferredCredentialTransactionIdResponse.getBody().get(TRANSACTION_ID);
        assertThat(transactionIdNode).isNotNull();
        var transactionId = transactionIdNode.getAsString();
        assertThat(transactionId).isNotNull();

        walletBatchEntry.setTransactionId(UUID.fromString(transactionId));
        return walletBatchEntry;
    }
    OAuthAuthorizationServerMetadata getIssuerWellKnownConfiguration(WalletEntry walletEntry) {
        final var rawMetadata = discoverMetadata(walletEntry, "openid-configuration");
        requireMetadataIdentifier(rawMetadata, "issuer", walletEntry);
        walletEntry.setIssuerWellKnownConfigurationRaw(rawMetadata);

        try {
            ObjectMapper mapper = JsonMapper.builder()
                    .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                    .build();
            return mapper.treeToValue(rawMetadata, OAuthAuthorizationServerMetadata.class);
        } catch (JacksonException e) {
            throw new IllegalStateException("Failed to parse issuer well-known configuration", e);
        }
    }

    IssuerMetadata getIssuerWellKnownMetadata(WalletEntry walletEntry) {
        final var rawMetadata = discoverMetadata(walletEntry, "openid-credential-issuer");
        requireMetadataIdentifier(rawMetadata, "credential_issuer", walletEntry);
        walletEntry.setIssuerMetadataRaw(rawMetadata);

        try {
            final ObjectMapper mapper = JsonMapper.builder()
                    .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
                    .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                    .build();
            return mapper.treeToValue(rawMetadata, IssuerMetadata.class);
        } catch (JacksonException e) {
            throw new IllegalStateException("Failed to parse issuer metadata", e);
        }
    }

    // Swiss issuance profile §12.2.2: support both appended OIDC and inserted well-known paths.
    // Prefer the mandatory appended location; only an absent endpoint warrants trying the alternative.
    private JsonNode discoverMetadata(WalletEntry entry, String discoveryName) {
        final URI identifier = entry.getIssuerUri();
        final String wellKnown = "/.well-known/" + discoveryName;
        final URI appended = UriComponentsBuilder.fromUri(identifier).pathSegment(".well-known", discoveryName).build(true).toUri();
        try {
            return retrieveMetadata(entry, appended);
        } catch (HttpClientErrorException.NotFound e) {
            final URI inserted = UriComponentsBuilder.fromUri(identifier)
                    .replacePath(wellKnown + identifier.getRawPath()).build(true).toUri();
            if (appended.equals(inserted)) {
                throw e;
            }
            return retrieveMetadata(entry, inserted);
        }
    }

    private JsonNode retrieveMetadata(WalletEntry entry, URI discoveryUri) {
        final URI contextualized = wallet.getIssuerContext().getContextualizedUri(discoveryUri);
        if (!wallet.getProfile().signedMetadataPreferred()) {
            return wallet.getRestClient().get()
                    .uri(contextualized)
                    .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                    .retrieve()
                    .body(JsonNode.class);
        }

        final String jwt = wallet.getRestClient().get()
                .uri(contextualized)
                .header(HttpHeaders.ACCEPT, APPLICATION_JWT)
                .retrieve()
                .body(String.class);
        final var signer = wallet.getTrustedIssuerMetadataSigner();
        if (signer == null) {
            // Historical artifact-inspection tests deliberately read metadata without establishing trust.
            return JwtSupport.decodePayloadToJsonNode(jwt);
        }
        final var signed = signer.verify(jwt, "openidvci-issuer-metadata+jwt", "swiss-profile-issuance:1.0.0");
        final var metadata = new ObjectMapper().readTree(signed.getPayload().toString());
        requireMetadataIdentifier(metadata, "sub", entry);
        if (!metadata.path("iat").isIntegralNumber()) {
            throw new IllegalStateException("Signed issuer metadata must contain iat");
        }
        return metadata;
    }

    // OID4VCI §12.2.4 and RFC 8414 §3.3 require exact string equality, not contextualized routing URLs.
    private void requireMetadataIdentifier(JsonNode metadata, String field, WalletEntry entry) {
        if (metadata == null || !entry.getCredentialOffer().getCredentialIssuerUriAsString()
                .equals(metadata.path(field).asString())) {
            throw new IllegalStateException("Issuer metadata " + field + " does not match the Credential Offer identifier");
        }
    }

    OAuthToken collectToken(WalletEntry walletEntry) {
        final URI tokenUri = wallet.getIssuerContext().getContextualizedUri(walletEntry.getIssuerTokenUri());
        final String preAuthorizedCode = walletEntry.getPreAuthorizedCode();

        final MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add(GRANT_TYPE, "urn:ietf:params:oauth:grant-type:pre-authorized_code");
        params.add("pre-authorized_code", preAuthorizedCode);
        if (walletEntry.getTransactionCode() != null) {
            params.add(TRANSACTION_CODE, walletEntry.getTransactionCode());
        }

        return wallet.getRestClient().post()
                .uri(tokenUri)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .body(params)
                .retrieve()
                .body(OAuthToken.class);
    }
    ResponseEntity<NonceResponse> collectNonce(WalletEntry walletEntry) {
        String nonceEndpointStr = walletEntry.getIssuerMetadata().getNonceEndpoint();
        if (nonceEndpointStr == null) {
            throw new IllegalStateException("nonce_endpoint not available in issuer metadata");
        }
        final URI cnonceURI = wallet.getIssuerContext().getContextualizedUri(URI.create(nonceEndpointStr));
        return wallet.getRestClient().post()
                .uri(cnonceURI)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .retrieve()
                .toEntity(NonceResponse.class);
    }
    String collectCNonce(WalletEntry walletEntry) {
        final ResponseEntity<NonceResponse> response = collectNonce(walletEntry);
        final NonceResponse body = response.getBody();
        if (body == null) {
            throw new IllegalStateException("NonceResponse body is null");
        }
        return body.getcNonce();
    }
    List<String> getVerifiableCredentialFromIssuer(final WalletBatchEntry batchEntry) {
        CredentialResponse credentialResponse = postCredentialRequest(batchEntry);
        return extractIssuedCredentials(batchEntry, credentialResponse);
    }
    private List<String> getVerifiableCredentialFromIssuerWithFreshProofs(final WalletBatchEntry batchEntry) {
        CredentialResponse credentialResponse = postCredentialRequestWithFreshProofs(batchEntry);
        return extractIssuedCredentials(batchEntry, credentialResponse);
    }
    private List<String> extractIssuedCredentials(
            final WalletBatchEntry batchEntry,
            final CredentialResponse credentialResponse
    ) {
        assertThat(credentialResponse.getBody()).isNotNull();
        var credentialsElement = credentialResponse.getBody().get(CREDENTIALS);
        assertThat(credentialsElement).isNotNull();
        assertThat(credentialsElement.isJsonArray()).isTrue();

        var credentialsArray = credentialsElement.getAsJsonArray();
        assertThat(credentialsArray.size()).isEqualTo(batchEntry.getProofs().size());

        List<String> issued = new ArrayList<>();
        for (JsonElement elem : credentialsArray) {
            String jwt = elem.getAsJsonObject().get(CREDENTIAL).getAsString();
            issued.add(jwt);
        }

        return issued;
    }
    private CredentialResponse postCredentialRequestWithFreshProofs(final WalletBatchEntry batchEntry) {
        batchEntry.setCNonce(collectCNonce(batchEntry));
        batchEntry.createProofs();

        try {
            return postCredentialRequest(batchEntry);
        } catch (HttpClientErrorException.BadRequest ex) {
            if (!isHolderBindingProofTimeWindowError(ex)) {
                throw ex;
            }

            batchEntry.setCNonce(collectCNonce(batchEntry));
            batchEntry.createProofs();
            return postCredentialRequest(batchEntry);
        }
    }
    private boolean isHolderBindingProofTimeWindowError(final HttpClientErrorException.BadRequest ex) {
        final String body = ex.getResponseBodyAsString();
        return body.contains("\"error\":\"invalid_proof\"")
                && body.contains("Holder Binding proof was not issued at an acceptable time");
    }
    private CredentialResponse postDeferredCredentialRequest(final WalletBatchEntry walletEntry) {
        if (walletEntry.getTransactionId() == null) {
            throw new IllegalStateException("Transaction ID is not set in wallet entry.");
        }

        var deferredCredentialUri = walletEntry.getIssuerDeferredCredentialUri();
        var token = walletEntry.getToken();
        var request = new DeferredCredentialEndpointRequest();
        request.setTransactionId(walletEntry.getTransactionId());

        String requestPayload;
        try {
            requestPayload = new ObjectMapper().writeValueAsString(request);
        } catch (JacksonException e) {
            throw new IllegalStateException("Cannot serialize deferred credential request", e);
        }

        final String finalPayload = wallet.getProfile().encryption()
                ? encryptCredentialRequestPayload(walletEntry, requestPayload)
                : requestPayload;

        String bearerToken = token.getAccessToken();

        final String doPProofForCredentialRequest = deferredDpopProof(walletEntry, deferredCredentialUri, token);

        var requestBuilder = wallet.getRestClient().post()
                .uri(wallet.getIssuerContext().getContextualizedUri(deferredCredentialUri))
                .header(SWIYU_API_VERSION_HEADER, SwiyuApiVersionConfig.V1.getValue())
                .header(HttpHeaders.CONTENT_TYPE, wallet.getProfile().encryption() ? APPLICATION_JWT : MediaType.APPLICATION_JSON_VALUE)
                .header(HttpHeaders.AUTHORIZATION, BEARER_PREFIX + bearerToken);

        if (doPProofForCredentialRequest != null) {
            requestBuilder = requestBuilder.header(DPOP, doPProofForCredentialRequest);
        }

        final ResponseEntity<String> response = requestBuilder
                .body(finalPayload)
                .retrieve()
                .toEntity(String.class);

        int responseCode = response.getStatusCode().value();
        String rawResponse = response.getBody();
        String responseBody = rawResponse;
        assertThat(responseCode)
                .withFailMessage("POST issuer deferred credential request failed: url [%s], code [%d], body [%s], encryption=%s"
                        .formatted(deferredCredentialUri, responseCode, responseBody, wallet.getProfile().encryption()))
                .isIn(List.of(200, 202));

        if (wallet.getProfile().encryption()) {
            JWESupport.assertIsJWE(responseBody);
            responseBody = JweUtil.decrypt(responseBody, walletEntry.getEphemeralEncryptionKey(), JweDecryptionLimits.defaults());
        }

        return rememberDeferredResponse(walletEntry, responseCode, responseBody, rawResponse);
    }

    private String deferredDpopProof(final WalletBatchEntry walletEntry, final URI deferredCredentialUri, final OAuthToken token) {
        if (!DPOP.equals(token.getTokenType())) {
            return null;
        }
        return DPoPSupport.createDpopProofForToken(
                deferredCredentialUri.toString(),
                collectDPoPNonce(walletEntry),
                wallet.getDpopKeyPair(),
                wallet.getDpopPublicKey(),
                token.getAccessToken()
        );
    }

    private CredentialResponse rememberDeferredResponse(
            final WalletBatchEntry walletEntry, final int responseCode, final String responseBody, final String rawResponse) {
        final JsonObject credentialResponse = JsonParser.parseString(responseBody).getAsJsonObject();

        if (credentialResponse.has(CREDENTIALS)) {
            walletEntry.clearIssuedCredentials();
            final JsonArray credentials = credentialResponse.getAsJsonArray(CREDENTIALS);
            credentials.forEach(c -> {
                final String credential = c.getAsJsonObject().get(CREDENTIAL).getAsString();
                walletEntry.storeReceivedCredential(credential);
            });
        }

        if (credentialResponse.has(TRANSACTION_ID)) {
            final String transactionIdRaw = credentialResponse.get(TRANSACTION_ID).getAsString();
            walletEntry.setTransactionId(UUID.fromString(transactionIdRaw));
        }

        final CredentialResponse completeCredentialResponse = new CredentialResponse(responseCode, credentialResponse, rawResponse);

        walletEntry.setCredentialResponse(completeCredentialResponse);

        return completeCredentialResponse;
    }
    // The protocol boundary wraps metadata and cryptographic failures with its stable diagnostic exception.
    @SuppressWarnings("PMD.AvoidCatchingGenericException")
    String encryptCredentialRequestPayload(final WalletEntry walletEntry, final String requestJson) {
        if (!wallet.getProfile().encryption()) {
            throw new IllegalStateException("Wallet payload encryption must be enabled");
        }

        try {
            var metadata = walletEntry.getIssuerMetadata();
            var requestEncryptionMetadata = metadata.getCredentialRequestEncryption();

            final Map<String, Object> issuerKeyMap = issuerEncryptionKey(requestEncryptionMetadata.getJwks());

            var issuerKey = JWK.parse(issuerKeyMap);

            if (walletEntry.getEphemeralEncryptionKey() == null) {
                walletEntry.generateEphemeralEncryptionKey();
            }

            var header = new JWEHeader.Builder(
                    JWEAlgorithm.ECDH_ES,
                    EncryptionMethod.parse(resolveCredentialRequestEncryptionEnc(
                            requestEncryptionMetadata.getEncValuesSupported())))
                    .contentType("JWT")
                    .compressionAlgorithm(CompressionAlgorithm.DEF)
                    .keyID(issuerKey.getKeyID())
                    .build();

            var jweObject = new JWEObject(header, new Payload(requestJson));
            jweObject.encrypt(new ECDHEncrypter(issuerKey.toECKey()));

            return jweObject.serialize();

        } catch (Exception e) {
            throw new IllegalStateException("Error during encryption", e);
        }
    }
    @SuppressWarnings("unchecked")
    private Map<String, Object> issuerEncryptionKey(final Object jwksObject) {
        final Map<String, Object> issuerKeyMap;
        if (jwksObject instanceof List<?> jwksList && !jwksList.isEmpty()) {
            issuerKeyMap = (Map<String, Object>) jwksList.get(0);
        } else if (jwksObject instanceof Map<?, ?> jwksMap && jwksMap.containsKey("keys")) {
            var keys = (List<?>) jwksMap.get("keys");
            issuerKeyMap = (Map<String, Object>) keys.get(0);
        } else if (jwksObject instanceof Map<?, ?> singleKey) {
            issuerKeyMap = (Map<String, Object>) singleKey;
        } else {
            throw new IllegalStateException("Unexpected JWKS format in issuer metadata: " + jwksObject);
        }
        return issuerKeyMap;
    }

    CredentialResponse getCredentialFromTransactionId(WalletBatchEntry walletBatchEntry) {
        return postDeferredCredentialRequest(walletBatchEntry);
    }
    CredentialResponse renewedCredentials(WalletBatchEntry batchEntry) {
        final String nonce = collectCNonce(batchEntry);
        batchEntry.generateHolderKeys();
        batchEntry.createProofs(nonce);

        return postCredentialRequest(batchEntry);
    }
    WalletBatchEntry collectOffer(final URI offerDeepLink) {
        final WalletBatchEntry entry = wallet.createWalletBatchEntry();
        return collectOffer(entry, offerDeepLink, null);
    }
    WalletBatchEntry collectOffer(final URI offerDeepLink, final Integer count) {
        final WalletBatchEntry entry = wallet.createWalletBatchEntry();
        return collectOffer(entry, offerDeepLink, count);
    }
    WalletBatchEntry collectOffer(final WalletBatchEntry entry, final URI offerDeepLink) {
        return collectOffer(entry, offerDeepLink, null);
    }
    WalletBatchEntry collectOffer(final WalletBatchEntry entry, final URI offerDeepLink, final Integer count) {
        receiveOfferAndCollectToken(entry, offerDeepLink, count);
        getVerifiableCredentialFromIssuerWithFreshProofs(entry);
        return entry;
    }

    /**
     * Prepares the Wallet state for a Credential Request without sending that request. This keeps offer parsing,
     * metadata discovery, token collection, holder-key generation, nonce retrieval and proof creation identical for
     * custom negative request tests.
     */
    WalletBatchEntry prepareOffer(final URI offerDeepLink) {
        final WalletBatchEntry entry = wallet.createWalletBatchEntry();
        receiveOfferAndCollectToken(entry, offerDeepLink, null);
        entry.setCNonce(collectCNonce(entry));
        entry.createProofs();
        return entry;
    }

    /**
     * The steps of the OID4VCI flow before the Credential Request: reads the Credential Offer and the Issuer metadata,
     * exchanges the Pre-Authorized Code for an access token (Token Request) and generates the holder keys. The entry is
     * ready for a Credential Request, which the caller sends, for a test that needs to send it its own way or repeat it.
     */
    WalletBatchEntry receiveOfferAndCollectToken(final WalletBatchEntry entry, final URI offerDeepLink, final Integer count) {
        entry.receiveDeepLinkAndValidateIt(offerDeepLink);
        entry.setIssuerWellKnownConfiguration(getIssuerWellKnownConfiguration(entry));
        entry.setIssuerMetadata(getIssuerWellKnownMetadata(entry));
        entry.setCredentialConfigurationSupported();

        if (wallet.getProfile().dpop()) {
            final String nonceInitial = collectDPoPNonce(entry);
            final String tokenDPoP = DPoPSupport.createDpopProofForToken(
                    entry.getIssuerTokenUri().toString(), nonceInitial, wallet.getDpopKeyPair(), wallet.getDpopPublicKey());
            entry.setToken(collectTokenWithDPoP(entry, tokenDPoP));
        } else {
            entry.setToken(collectToken(entry));
        }

        if (count == null) {
            entry.generateHolderKeys();
        } else {
            entry.generateHolderKeys(count);
        }

        return entry;
    }

    CredentialResponse postCredentialRequest(final WalletBatchEntry walletEntry) {
        return postCredentialRequest(walletEntry, null);
    }

    /**
     * The Credential Request (OID4VCI §8.2) with an explicit DPoP proof instead of the one the Wallet would build.
     *
     * @param dpopProofOverride the DPoP proof to send, for a test that deliberately sends a wrong one (see
     *                          {@code DpopProof}); {@code null} sends the conformant proof when the profile uses DPoP
     */
    // The protocol boundary wraps metadata and cryptographic failures with its stable diagnostic exception.
    @SuppressWarnings("PMD.AvoidCatchingGenericException")
    CredentialResponse postCredentialRequest(final WalletBatchEntry walletEntry, final String dpopProofOverride) {
        final URI credentialUri = walletEntry.getIssuerCredentialUri();
        final String requestPayload = createCredentialRequestPayload(walletEntry);
        final String finalPayload = wallet.getProfile().encryption()
                ? encryptCredentialRequestPayload(walletEntry, requestPayload)
                : requestPayload;
        final ResponseEntity<String> response = postCredentialRequestPayload(
                walletEntry, credentialUri, walletEntry.getToken(), finalPayload, dpopProofOverride);

        int responseCode = response.getStatusCode().value();
        String rawResponse = response.getBody();
        String responseBody = rawResponse;
        assertThat(responseCode)
                .withFailMessage("POST issuer credential request failed: url [%s], code [%d], body [%s], encryption=%s"
                        .formatted(credentialUri, responseCode, responseBody, wallet.getProfile().encryption()))
                .isIn(List.of(200, 202));

        if (wallet.getProfile().encryption()) {
            try {
                JWESupport.assertIsJWE(responseBody);
                responseBody = JweUtil.decrypt(responseBody, walletEntry.getEphemeralEncryptionKey(), JweDecryptionLimits.defaults());
            } catch (Exception e) {
                throw new IllegalStateException("Error decrypting credential response", e);
            }
        }

        final JsonObject credentialResponse = JsonParser.parseString(responseBody).getAsJsonObject();

        if (credentialResponse.has(CREDENTIALS)) {

            final JsonArray credentials = credentialResponse.getAsJsonArray(CREDENTIALS);
            credentials.forEach(c -> {
                final String credential = c.getAsJsonObject().get(CREDENTIAL).getAsString();
                walletEntry.storeReceivedCredential(credential);
            });
        }

        if (credentialResponse.has(TRANSACTION_ID)) {
            final String transactionIdRaw = credentialResponse.get(TRANSACTION_ID).getAsString();
            walletEntry.setTransactionId(UUID.fromString(transactionIdRaw));
        }

        final CredentialResponse completeCredentialResponse = new CredentialResponse(responseCode, credentialResponse, rawResponse);

        walletEntry.setCredentialResponse(completeCredentialResponse);

        return completeCredentialResponse;
    }
    /**
     * Creates the same Credential Request plaintext as the regular Wallet flow without posting it. Negative protocol
     * tests can add one deliberate mutation while retaining valid proofs and response-encryption parameters.
     */
    String createCredentialRequestPayload(final WalletBatchEntry walletEntry) {

        var proofsDto = new ProofsDto();
        proofsDto.setJwt(walletEntry.serializeRequestProofs());

        var metadata = walletEntry.getIssuerMetadata();
        var requestDto = new CreateCredentialRequest()
                .credentialConfigurationId(walletEntry.getCredentialOffer().getCredentialConfiguraionId())
                .proofs(proofsDto);
        if (wallet.getProfile().encryption()) {
            walletEntry.generateEphemeralEncryptionKey();

            final Map<String, Object> jwk = walletEntry.getEphemeralEncryptionKey().toPublicJWK().toJSONObject();
            var encryptionMetadata = metadata.getCredentialResponseEncryption();
            var responseEncryption = new CredentialResponseEncryption()
                    .enc(resolveCredentialResponseEncryptionEnc(encryptionMetadata.getEncValuesSupported()))
                    .jwk(jwk);

            requestDto.credentialResponseEncryption(responseEncryption);
        }

        try {
            return new ObjectMapper().writeValueAsString(requestDto);
        } catch (JacksonException ex) {
            throw new IllegalStateException("Failed to serialize credential request payload", ex);
        }
    }

    /**
     * Posts a caller-supplied Credential Request plaintext using the Wallet's configured encryption, authorization
     * and DPoP behavior. Intended for negative protocol tests that cannot use the generated request DTO.
     */
    ResponseEntity<String> postCredentialRequestWithCustomPayload(
            final WalletBatchEntry walletEntry,
            final String requestPayload
    ) {
        final URI credentialUri = walletEntry.getIssuerCredentialUri();
        final OAuthToken token = walletEntry.getToken();
        final String finalPayload = wallet.getProfile().encryption()
                ? encryptCredentialRequestPayload(walletEntry, requestPayload)
                : requestPayload;

        return postCredentialRequestPayload(walletEntry, credentialUri, token, finalPayload, null);
    }

    /**
     * Posts an already encrypted Credential Request through the normal Wallet authorization and DPoP transport path.
     */
    ResponseEntity<String> postCredentialRequestWithEncryptedPayload(
            final WalletBatchEntry walletEntry,
            final String encryptedPayload
    ) {
        if (!wallet.getProfile().encryption()) {
            throw new IllegalStateException("Wallet payload encryption must be enabled");
        }

        return postCredentialRequestPayload(
                walletEntry,
                walletEntry.getIssuerCredentialUri(),
                walletEntry.getToken(),
                encryptedPayload,
                null
        );
    }

    private ResponseEntity<String> postCredentialRequestPayload(
            final WalletBatchEntry walletEntry,
            final URI credentialUri,
            final OAuthToken token,
            final String finalPayload,
            final String dpopProofOverride
    ) {

        var requestBuilder = wallet.getRestClient().post()
                .uri(wallet.getIssuerContext().getContextualizedUri(credentialUri))
                .header(HttpHeaders.CONTENT_TYPE, wallet.getProfile().encryption() ? APPLICATION_JWT : MediaType.APPLICATION_JSON_VALUE)
                .header(HttpHeaders.AUTHORIZATION, BEARER_PREFIX + token.getAccessToken())
                .header(SWIYU_API_VERSION_HEADER, SwiyuApiVersionConfig.V1.getValue());

        if (dpopProofOverride != null) {
            requestBuilder = requestBuilder.header(DPOP, dpopProofOverride);
        } else if (wallet.getProfile().dpop()) {
            requestBuilder = requestBuilder.header(DPOP, generateDpopForCredentialEndpoint(walletEntry));
        }

        return requestBuilder
                .body(finalPayload)
                .retrieve()
                .toEntity(String.class);
    }

    String resolveCredentialResponseEncryptionEnc(final List<String> supportedEncValues) {
        return resolveEncryptionEnc(supportedEncValues, wallet.getProfile().credentialResponseEncryptionEnc());
    }
    private String resolveCredentialRequestEncryptionEnc(final List<String> supportedEncValues) {
        return resolveEncryptionEnc(supportedEncValues, wallet.getProfile().credentialRequestEncryptionEnc());
    }
    private String resolveEncryptionEnc(final List<String> supportedEncValues, final String requestedEnc) {
        if (requestedEnc != null) {
            return requestedEnc;
        }

        return WalletJwe.selectContentEncryption(supportedEncValues).getName();
    }
    String collectDPoPNonce(WalletEntry walletEntry) {
        ResponseEntity<NonceResponse> response = collectNonce(walletEntry);
        return response.getHeaders().getFirst("dpop-nonce");
    }
    OAuthToken collectTokenWithDPoP(WalletEntry walletEntry, String doPProof) {
        final URI tokenUri = wallet.getIssuerContext().getContextualizedUri(walletEntry.getIssuerTokenUri());
        final String preAuthorizedCode = walletEntry.getPreAuthorizedCode();

        final MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add(GRANT_TYPE, "urn:ietf:params:oauth:grant-type:pre-authorized_code");
        params.add("pre-authorized_code", preAuthorizedCode);
        if (walletEntry.getTransactionCode() != null) {
            params.add(TRANSACTION_CODE, walletEntry.getTransactionCode());
        }

        final ResponseEntity<OAuthToken> response = wallet.getRestClient().post()
                .uri(tokenUri)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .header(DPOP, doPProof)
                .body(params)
                .retrieve()
                .toEntity(OAuthToken.class);

        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        return response.getBody();
    }
    OAuthToken collectRefreshTokenWithDPoP(WalletEntry walletEntry, String doPProof) {
        final URI tokenUri = wallet.getIssuerContext().getContextualizedUri(walletEntry.getIssuerTokenUri());

        final MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add(GRANT_TYPE, REFRESH_TOKEN);
        params.add(REFRESH_TOKEN, walletEntry.getToken().getRefreshToken());

        final ResponseEntity<OAuthToken> response = wallet.getRestClient().post()
                .uri(tokenUri)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .header(DPOP, doPProof)
                .body(params)
                .retrieve()
                .toEntity(OAuthToken.class);

        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        return response.getBody();
    }
    OAuthToken refreshTokenWithDPoP(WalletEntry walletEntry, String doPProof) {
        final URI tokenUri = wallet.getIssuerContext().getContextualizedUri(walletEntry.getIssuerTokenUri());
        final String refreshToken = walletEntry.getToken().getRefreshToken();

        assertThat(refreshToken).isNotNull().isNotEmpty();

        final MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add(GRANT_TYPE, REFRESH_TOKEN);
        params.add(REFRESH_TOKEN, refreshToken);

        final ResponseEntity<OAuthToken> response = wallet.getRestClient().post()
                .uri(tokenUri)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .header(DPOP, doPProof)
                .body(params)
                .retrieve()
                .toEntity(OAuthToken.class);

        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        return response.getBody();
    }
    void postCredentialRequestWithCustomDPoP(WalletBatchEntry batchEntry, String customDpopProof, URI credentialUri) {
        final OAuthToken token = batchEntry.getToken();
        final String bearerToken = token.getAccessToken();
        var proofsDto = new ProofsDto();
        proofsDto.setJwt(batchEntry.serializeRequestProofs());
        var requestDto = new CreateCredentialRequest()
                .credentialConfigurationId(batchEntry.getCredentialOffer().getCredentialConfiguraionId())
                .proofs(proofsDto);

        final String requestPayload;
        try {
            requestPayload = new ObjectMapper().writeValueAsString(requestDto);
        } catch (JacksonException ex) {
            throw new IllegalStateException("Failed to serialize credential request payload", ex);
        }

        var requestBuilder = wallet.getRestClient().post()
                .uri(wallet.getIssuerContext().getContextualizedUri(credentialUri))
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .header(HttpHeaders.AUTHORIZATION, BEARER_PREFIX + bearerToken);

        if (customDpopProof != null) {
            requestBuilder = requestBuilder.header(DPOP, customDpopProof);
        }

        final ResponseEntity<String> response = requestBuilder
                .body(requestPayload)
                .retrieve()
                .toEntity(String.class);

        int responseCode = response.getStatusCode().value();
        String responseBody = response.getBody();
        assertThat(responseCode)
                .withFailMessage("POST issuer credential request failed: url [%s], code [%d], body [%s]"
                        .formatted(credentialUri, responseCode, responseBody))
                .isIn(List.of(200, 202));
    }
    String generateDpopForCredentialEndpoint(final WalletEntry walletEntry) {
        walletEntry.setCNonce(collectDPoPNonce(walletEntry));
        return DPoPSupport.createDpopProofForToken(
                walletEntry.getIssuerCredentialUri().toString(),
                walletEntry.getCNonce(),
                wallet.getDpopKeyPair(),
                wallet.getDpopPublicKey(),
                walletEntry.getToken().getAccessToken()
        );
    }
}
