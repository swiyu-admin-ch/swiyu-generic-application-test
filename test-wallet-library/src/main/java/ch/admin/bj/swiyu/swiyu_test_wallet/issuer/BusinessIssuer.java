package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import java.time.Instant;
import ch.admin.bj.swiyu.gen.issuer.api.ActuatorApi;
import ch.admin.bj.swiyu.gen.issuer.api.CredentialApiApi;
import ch.admin.bj.swiyu.gen.issuer.api.StatusListApiApi;
import ch.admin.bj.swiyu.gen.issuer.invoker.ApiClient;
import ch.admin.bj.swiyu.gen.issuer.model.*;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.DpopAuthorizationInterceptor;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.HttpTraceInterceptor;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

@Getter
@Slf4j
// This test-facing facade intentionally assembles the generated Issuer management APIs.
@SuppressWarnings("PMD.CouplingBetweenObjects")
public class BusinessIssuer {

    private CredentialApiApi credentialApi;
    private StatusListApiApi statusListApi;
    private ActuatorApi actuatorApi;

    private StatusList statusList;
    private final IssuerConfig issuerConfig;
    private String bearerToken;
    private DpopAuthorizationInterceptor dpopAuthorization;
    private HttpTraceInterceptor traceInterceptor;
    /** For the management calls authenticated by a signed JWT in the body: no default headers, same trace as the others. */
    private RestClient signedJwtClient;
    private Consumer<StatusList> statusListCreatedListener;

    public BusinessIssuer(IssuerConfig issuerConfig) {
        this.issuerConfig = issuerConfig;
        configureApis();
    }
    public void useBearerToken(String token) {
        bearerToken = token;
        configureApis();
    }

    /** Authorizes every following call with this DPoP-bound access token and a fresh proof of the key it is bound to. */
    public void useDpopToken(final String token, final JWK dpopKey) {
        dpopAuthorization = new DpopAuthorizationInterceptor(token, dpopKey);
        configureApis();
    }

    public void onStatusListCreated(final Consumer<StatusList> listener) {
        statusListCreatedListener = listener;
    }

    /**
     * Associates an already persisted status list with a new client for the same logical Issuer and database schema.
     *
     * <p>No management API call is performed. The caller is responsible for ensuring that the list belongs to the
     * current Issuer identity and remains available in its database.
     */
    public StatusList useStatusList(final StatusList existingStatusList) {
        if (existingStatusList == null) {
            throw new IllegalArgumentException("Existing status list is required");
        }
        return rememberStatusList(existingStatusList);
    }

    private void applyStoredBearerToken(ApiClient apiClient) {
        if (bearerToken != null && !bearerToken.isBlank()) {
            apiClient.addDefaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + bearerToken);
        }
    }

    public StatusList createStatusList(int size, int bits) {
        ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate statusListCreate = new ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate();
        statusListCreate.setMaxLength(size);
        statusListCreate.setConfig(new StatusListCreateConfig().bits(bits));

        return rememberStatusList(statusListApi.createStatusList(statusListCreate));
    }

    public StatusList createStatusList(int size, int bits, ConfigurationOverride configurationOverride) {
        ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate statusListCreate = new ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate();
        statusListCreate.setMaxLength(size);
        statusListCreate.setConfig(new StatusListCreateConfig().bits(bits));
        statusListCreate.setConfigurationOverride(configurationOverride);

        return rememberStatusList(statusListApi.createStatusList(statusListCreate));
    }

    public StatusList createStatusList(int size, int bits, String jwt) {
        useBearerToken(jwt);

        ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate statusListCreate = new ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate();
        statusListCreate.setMaxLength(size);
        statusListCreate.setConfig(new StatusListCreateConfig().bits(bits));

        return rememberStatusList(statusListApi.createStatusList(statusListCreate));
    }

    public CredentialWithDeeplinkResponse createCredentialOffer(String supportedMetadataId) {
        return createCredentialOffer(supportedMetadataId, CredentialOffer.defaultSubjectData(), false);
    }

    public CredentialWithDeeplinkResponse createCredentialOfferWithTransactionCode(String supportedMetadataId) {
        return createCredentialOfferWithTransactionCode(
                supportedMetadataId,
                new TransactionCodeConfig()
                        .useTxCode(true)
                        .length(6));
    }

    public CredentialWithDeeplinkResponse createCredentialOfferWithTransactionCode(
            String supportedMetadataId,
            TransactionCodeConfig transactionCodeConfig) {
        final var credentialMetadata = new CredentialOfferMetadataDto().deferred(false);
        final var offer = createCredentialOfferRequest(
                supportedMetadataId, credentialMetadata, CredentialOffer.defaultSubjectData());
        offer.setTxCodeConfig(transactionCodeConfig);

        return createCredential(offer);
    }

    public CredentialWithDeeplinkResponse createCredentialOffer(String supportedMetadataId, Map<String, Object> subjectClaims) {
        return createCredentialOffer(supportedMetadataId, subjectClaims, false);
    }

    public CredentialWithDeeplinkResponse createCredentialOffer(String supportedMetadataId,
                                                                Map<String, Object> subjectClaims,
                                                                CredentialOfferMetadataDto credentialMetadata) {
        var offer = createCredentialOfferRequest(supportedMetadataId, credentialMetadata, subjectClaims);

        return createCredential(offer);
    }

    public CredentialWithDeeplinkResponse createCredentialOffer(String supportedMetadataId, Map<String, Object> subjectClaims, final boolean deferred) {
        CredentialOfferMetadataDto credentialOfferMetadataDto = new CredentialOfferMetadataDto();
        credentialOfferMetadataDto.setDeferred(deferred);

        var offer = createCredentialOfferRequest(supportedMetadataId, credentialOfferMetadataDto, subjectClaims);

        return createCredential(offer);
    }

    public CredentialWithDeeplinkResponse createDeferredCredentialOffer(String supportedMetadataId) {
        return createCredentialOffer(supportedMetadataId, CredentialOffer.defaultSubjectData(), true);
    }

    public CredentialWithDeeplinkResponse createDeferredCredentialOffer(String supportedMetadataId, Map<String, Object> subjectClaims) {
        return createCredentialOffer(supportedMetadataId, subjectClaims, true);
    }

    public CredentialWithDeeplinkResponse createCredential(CreateCredentialOfferRequest offer) {
        return credentialApi.createCredential1(offer);
    }

    public void updateState(UUID id,
                            ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType newState) {
        updateCredentialStatus(id, newState);
    }

    public UpdateStatusResponse updateCredentialStatus(
            UUID id,
            ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType newState) {
        return credentialApi.updateCredentialStatus(id, newState);
    }

    public CredentialManagementDto getCredentialById(UUID id) {
        return credentialApi.getCredentialInformation(id);
    }
    public CredentialInfoResponse getCredentialOfferById(UUID managementId, UUID offerId) {
        return credentialApi.getCredentialOfferInformation(managementId, offerId);
    }

    public StatusResponse getCredentialOfferStatusById(UUID managementId, UUID offerId) {
        return credentialApi.getCredentialStatus1(managementId, offerId);
    }

    public StatusList getStatusListById(UUID statusListId) {
        return statusListApi.getStatusListInformation(statusListId);
    }

    public StatusResponse getStatusById(UUID id) {
        return credentialApi.getCredentialStatus(id);
    }
    public StatusList updateStatusListRegistryEntry(UUID statusListId, StatusListUpdate statusListUpdate) {
        return statusListApi.updateStatusListRegistryEntry(statusListId, statusListUpdate);
    }

    public void verifyStatus(final UUID id, final CredentialStatusType credentialStatusType) {
        final StatusResponse response = getStatusById(id);
        assertThat(response.getStatus()).isEqualTo(credentialStatusType);
    }

    public UpdateStatusResponse updateCredentialForDeferredFlowRequestCreation(UUID id, Map<String, Object> body) {
        return credentialApi.updateCredentialForDeferredFlow(id, JsonConverter.toJsonString(body));
    }

    public UpdateStatusResponse updateCredentialForDeferredFlowV2(UUID id, Map<String, Object> body) {
        final var client = credentialApi.getApiClient();
        return client.getRestClient().patch()
                .uri(client.getBasePath() + "/management/api/credentials/v2/{id}", id)
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON)
                .body(JsonConverter.toJsonString(body))
                .retrieve()
                .body(UpdateStatusResponse.class);
    }

    public Map<String, Object> health() {
        return (Map<String, Object>) actuatorApi.health();
    }

    private CreateCredentialOfferRequest createCredentialOfferRequest(String supportedMetadataId, CredentialOfferMetadataDto credentialMetadata, Map<String, Object> subjectClaims) {
        final CreateCredentialOfferRequest offer = new CreateCredentialOfferRequest();
        offer.setCredentialSubjectData(subjectClaims);
        offer.setStatusLists(List.of(statusList.getStatusRegistryUrl()));
        offer.setCredentialMetadata(credentialMetadata);
        offer.setMetadataCredentialSupportedId(List.of(supportedMetadataId));
        offer.setOfferValiditySeconds(86400); // 24h
        return offer;
    }

    public StatusList createStatusListWithSignedJwt(final PrivateKey privateKey, final String keyId, int size, int bits) {
        String jwt;
        try {
            jwt = createSignedJwtForStatusList(privateKey, keyId, size, bits);
        } catch (JacksonException | JOSEException e) {
            throw new IllegalStateException(e);
        }

        final RestClient restClient = signedJwtClient;
        final String url = issuerConfig.getIssuerServiceUrl() + "/management/api/status-list";
        final StatusList response = restClient.post()
                .uri(url)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .body(jwt)
                .retrieve()
                .body(StatusList.class);
        return rememberStatusList(response);
    }
    public CredentialWithDeeplinkResponse createCredentialWithSignedJwt(final PrivateKey privateKey, final String keyId, final String supportedMetadataId) {
        return createCredentialWithSignedJwt(privateKey, keyId, supportedMetadataId, false);
    }

    public CredentialWithDeeplinkResponse createCredentialWithSignedJwt(final PrivateKey privateKey, final String keyId, final String supportedMetadataId, final boolean deferred) {
        String jwt;
        try {
            jwt = createSignedJwtForCredential(privateKey, keyId, supportedMetadataId, deferred);
        } catch (JacksonException | JOSEException e) {
            throw new IllegalStateException(e);
        }

        final RestClient restClient = signedJwtClient;
        final String url = issuerConfig.getIssuerServiceUrl() + "/management/api/credentials";
        return restClient.post()
                .uri(url)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .body(jwt)
                .retrieve()
                .body(CredentialWithDeeplinkResponse.class);
    }

    public void updateStateWithSignedJwt(final PrivateKey privateKey, final String keyId, final UUID id,
                                         final UpdateCredentialStatusRequestType newState) {
        String jwt;
        try {
            jwt = createSignedJwtForUpdateState(privateKey, keyId, newState);
        } catch (JOSEException e) {
            throw new IllegalStateException("Cannot sign JWT", e);
        }

        final RestClient restClient = signedJwtClient;
        final String url = issuerConfig.getIssuerServiceUrl() + "/management/api/credentials/" + id +
                          "/status?credentialStatus=" + newState;
        restClient.patch()
                .uri(url)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .body(jwt)
                .retrieve()
                .toBodilessEntity();
    }

    private StatusList rememberStatusList(final StatusList createdStatusList) {
        statusList = createdStatusList;
        if (statusListCreatedListener != null) {
            statusListCreatedListener.accept(createdStatusList);
        }
        return statusList;
    }

    private String createSignedJwtWithEcKey(final PrivateKey privateKey, final String keyId, final String data)
            throws JOSEException {
        final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .keyID(keyId)
                .build();

        final Instant now = Instant.now();
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(3600)))
                .subject("test-issuer")
                .audience("issuer-api")
                .claim("data", data)
                .build();

        final SignedJWT signedJWT = new SignedJWT(header, claimsSet);
        final JWSSigner signer = new ECDSASigner((ECPrivateKey) privateKey);
        signedJWT.sign(signer);

        return signedJWT.serialize();
    }

    private String createSignedJwtForStatusList(final PrivateKey privateKey, final String keyId, final int size,
                                                final int bits) throws JacksonException, JOSEException {
        final ObjectMapper mapper = new ObjectMapper();

        final StatusListCreate statusListCreate = new StatusListCreate();
        statusListCreate.setMaxLength(size);
        statusListCreate.setConfig(new StatusListCreateConfig().bits(bits));

        final String data = mapper.writeValueAsString(statusListCreate);

        return createSignedJwtWithEcKey(privateKey, keyId, data);
    }

    private String createSignedJwtForCredential(final PrivateKey privateKey, final String keyId,
                                                String supportedMetadataId, boolean deferred) throws JacksonException,
            JOSEException {
        final ObjectMapper mapper = new ObjectMapper();

        final CredentialOfferMetadataDto credentialOfferMetadataDto = new CredentialOfferMetadataDto();
        credentialOfferMetadataDto.setDeferred(deferred);

        final CreateCredentialOfferRequest offer = createCredentialOfferRequest(supportedMetadataId, credentialOfferMetadataDto, CredentialOffer.defaultSubjectData());

        final String data = mapper.writeValueAsString(offer);

        return createSignedJwtWithEcKey(privateKey, keyId, data);
    }

    private String createSignedJwtForUpdateState(final PrivateKey privateKey, final String keyId,
                                                 final UpdateCredentialStatusRequestType newState) throws JOSEException {
        final ObjectMapper mapper = new ObjectMapper();

        try {
            final String data = mapper.writeValueAsString(newState);
            return createSignedJwtWithEcKey(privateKey, keyId, data);
        } catch (JacksonException e) {
            throw new IllegalStateException("Cannot sign JWT for updating state", e);
        }
    }

    public void intercept(HttpTraceInterceptor interceptor) {
        traceInterceptor = interceptor;
        configureApis();
    }

    private void configureApis() {
        var builder = RestClient.builder();
        if (dpopAuthorization != null) {
            builder = builder.requestInterceptor(dpopAuthorization);
        }
        if (traceInterceptor != null) {
            builder = builder.requestInterceptor(traceInterceptor);
        }
        if (bearerToken != null && !bearerToken.isBlank()) {
            builder = builder.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + bearerToken);
        }
        RestClient restClient = builder.build();
        final RestClient.Builder signedJwtBuilder = RestClient.builder();
        if (traceInterceptor != null) {
            signedJwtBuilder.requestInterceptor(traceInterceptor);
        }
        signedJwtClient = signedJwtBuilder.build();
        var apiClient = new ApiClient(restClient).setBasePath(issuerConfig.getIssuerServiceUrl());
        applyStoredBearerToken(apiClient);
        credentialApi = new CredentialApiApi(apiClient);
        statusListApi = new StatusListApiApi(apiClient);
        actuatorApi = new ActuatorApi(apiClient);
    }
}
