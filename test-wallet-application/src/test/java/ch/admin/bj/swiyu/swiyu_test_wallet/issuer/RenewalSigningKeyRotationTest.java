package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.ConfigurationOverride;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialOfferMetadataDto;
import ch.admin.bj.swiyu.gen.issuer.model.CreateCredentialOfferRequest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.RenewalResponse;
import ch.admin.bj.swiyu.gen.issuer.model.StatusListCreate;
import ch.admin.bj.swiyu.gen.issuer.model.StatusListCreateConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.SwiyuDeeplink;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.condition.EnabledIf;
import org.mockserver.matchers.MatchType;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.sql.SQLException;
import java.text.ParseException;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;
import static org.mockserver.model.JsonBody.json;
import static org.springframework.http.HttpHeaders.ACCEPT;
import static org.springframework.http.HttpHeaders.CONTENT_TYPE;
import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.RENEWAL_SIGNING_KEYS)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
@EnabledIf(value = "renewalSigningRotationEnabled", disabledReason = "Bug ticket : EIDOMNI-1614")
class RenewalSigningKeyRotationTest extends BaseTest {

    // The dedicated rotation workflow opts in explicitly to reproduce EIDOMNI-1614.
    static boolean renewalSigningRotationEnabled() {
        return "true".equals(System.getProperty("renewalSigningRotation"));
    }

    @Test
    @DisplayName("EIDOMNI-1614")
    @XrayTest(
            key = "EIDOMNI-1614",
            summary = "Credential Issuer uses updated signing keys for renewal metadata and credentials",
            description = """
                    Given an issued Credential Offer using the original signing identity and status list.
                    When the Business Issuer rotates the signing key and DID and the Wallet starts renewal.
                    Then tenant metadata already verifies against the new signing key before credential collection.
                    The renewed credentials use the new signing key and a separate status list.
                    Each offer retains its own ConfigurationOverride and each status list retains its issuing DID.
                    Spec: EIDOMNI-1614; OID4VCI 1.0 §12.2.3; Swiss issuance profile §12.2.3;
                    Swiss anchor profile, JWT Validation with cryptographic keys from DIDs; Swiss VC profile §5.1.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1E_RENEW_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_M1_PROVIDE_METADATA_RELATED_TO_VCS)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    @Tag(ReportingTags.UCI_S1_CREATE_STATUS_LIST)
    @SuppressWarnings("PMD.ControlFlowInTest") // Clear the test's scoped renewal expectation even if an assertion fails.
    void credentialRenewal_whenSigningIdentityRotates_thenMetadataAndCredentialsUseNewKey() throws Exception {
        // Given
        final var originalStatusList = issuerManager.getStatusList();
        final var originalOverride = signingOverride(issuerConfig);
        final var rotatedIdentity = issuerConfig.getAdditionalSigningIdentities().getFirst();
        final var rotatedOverride = signingOverride(rotatedIdentity);
        final var originalKey = new ECDSAVerifier((ECPublicKey) issuerConfig.getKeyPair().getPublic());
        final var rotatedKey = new ECDSAVerifier((ECPublicKey) rotatedIdentity.getKeyPair().getPublic());
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var configurationIds = List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final var initialOffer = issuerManager.createCredential(new CreateCredentialOfferRequest()
                .metadataCredentialSupportedId(configurationIds)
                .credentialSubjectData(claims)
                .credentialMetadata(new CredentialOfferMetadataDto().deferred(false))
                .statusLists(List.of(originalStatusList.getStatusRegistryUrl()))
                .configurationOverride(originalOverride));
        final var deeplink = new SwiyuDeeplink(initialOffer.getOfferDeeplink());
        final URI metadataUri = UriComponentsBuilder
                .fromUri(wallet.getIssuerContext().getContextualizedUri(URI.create(deeplink.getCredentialIssuer())))
                .pathSegment(".well-known", "openid-credential-issuer")
                .build().toUri();
        final var initialMetadata = signedMetadata(metadataUri);
        assertThat(initialMetadata.getHeader().getKeyID())
                .isEqualTo(originalOverride.getVerificationMethod());
        assertThat(initialMetadata.verify(originalKey))
                .isTrue();
        final var entry = wallet.collectOffer(toUri(initialOffer.getOfferDeeplink()), 1);
        assertThat(entry.getIssuedCredentials())
                .hasSize(1);
        final var originalCredential = SignedJWT.parse(entry.getVerifiableCredential(0).split("~", 2)[0]);
        assertThat(originalCredential.getHeader().getKeyID())
                .isEqualTo(originalOverride.getVerificationMethod());
        assertThat(originalCredential.verify(originalKey))
                .isTrue();
        final var originalStatus = JSONObjectUtils.getJSONObject(originalCredential.getJWTClaimsSet().getJSONObjectClaim("status"),
                "status_list");
        assertThat(originalStatus.get("uri"))
                .isEqualTo(originalStatusList.getStatusRegistryUrl());
        issuerManager.verifyStatus(initialOffer.getManagementId(), CredentialStatusType.ISSUED);
        assertThat(offerOverrides(initialOffer.getManagementId()))
                .containsExactlyEntriesOf(Map.of(initialOffer.getOfferId(), originalOverride));

        // When
        final var rotatedStatusList = issuerManager.getStatusListApi().createStatusList(
                new StatusListCreate()
                        .maxLength(10_000)
                        .config(new StatusListCreateConfig().bits(2))
                        .configurationOverride(new ConfigurationOverride()
                                .issuerDid(rotatedIdentity.getIssuerDid())
                                .verificationMethod(rotatedIdentity.getIssuerAuthKeyId())));
        final var renewalResponse = new RenewalResponse()
                .metadataCredentialSupportedId(configurationIds)
                .credentialSubjectData(claims)
                .statusLists(List.of(rotatedStatusList.getStatusRegistryUrl()))
                .configurationOverride(rotatedOverride);
        // The current renewal callback supplies the new override for issuance.
        // If EIDOMNI-1614 exposes an earlier rotation input, configure it here before the metadata request.
        final var renewalRequest = request().withMethod("POST").withPath("/renewal")
                .withBody(json("{\"management_id\":\"" + initialOffer.getManagementId() + "\"}",
                        MatchType.ONLY_MATCHING_FIELDS));
        final var expectations = mockServerClient.when(renewalRequest,
                        Times.unlimited(), TimeToLive.unlimited(), 100)
                .respond(response().withStatusCode(200)
                        .withHeader(CONTENT_TYPE, APPLICATION_JSON_VALUE)
                        .withBody(new ObjectMapper().writeValueAsString(renewalResponse)));

        try {
            final var renewalMetadata = signedMetadata(metadataUri);
            final var refreshProof = DPoPSupport.createDpopProofForToken(
                    entry.getIssuerTokenUri().toString(), wallet.collectDPoPNonce(entry),
                    wallet.getDpopKeyPair(), wallet.getDpopPublicKey(), entry.getToken().getRefreshToken());
            entry.setToken(wallet.collectRefreshTokenWithDPoP(entry, refreshProof));
            entry.generateHolderKeys(1);
            entry.createProofs(wallet.collectCNonce(entry));
            wallet.postCredentialRequest(entry);

            // Then
            assertThat(entry.getIssuedCredentials())
                    .hasSize(2);
            final var renewedJwt = SignedJWT.parse(entry.getVerifiableCredential(1).split("~", 2)[0]);
            assertThat(renewedJwt.getHeader().getKeyID())
                    .isEqualTo(rotatedOverride.getVerificationMethod());
            assertThat(renewedJwt.verify(rotatedKey))
                    .isTrue();
            final var renewedStatus = JSONObjectUtils.getJSONObject(renewedJwt.getJWTClaimsSet().getJSONObjectClaim("status"),
                    "status_list");
            assertThat(renewedStatus.get("uri"))
                    .isEqualTo(rotatedStatusList.getStatusRegistryUrl());
            issuerManager.verifyStatus(initialOffer.getManagementId(), CredentialStatusType.ISSUED);
            assertThat(offerOverrides(initialOffer.getManagementId()))
                    .hasSize(2)
                    .containsEntry(initialOffer.getOfferId(), originalOverride)
                    .containsValue(rotatedOverride);
            assertThat(rotatedStatusList.getStatusRegistryUrl())
                    .isNotEqualTo(originalStatusList.getStatusRegistryUrl());

            final var oldListJwt = publishedStatusList(originalStatusList.getStatusRegistryUrl());
            final var newListJwt = publishedStatusList(rotatedStatusList.getStatusRegistryUrl());
            assertThat(oldListJwt.getHeader().getKeyID())
                    .isEqualTo(issuerConfig.getIssuerAuthKeyId());
            assertThat(oldListJwt.verify(new ECDSAVerifier(JWK.parseFromPEMEncodedObjects(
                    issuerConfig.getIssuerAuthKeyPemString()).toECKey())))
                    .isTrue();
            assertThat(newListJwt.getHeader().getKeyID())
                    .isEqualTo(rotatedIdentity.getIssuerAuthKeyId());
            assertThat(newListJwt.verify(new ECDSAVerifier(JWK.parseFromPEMEncodedObjects(
                    rotatedIdentity.getIssuerAuthKeyPemString()).toECKey())))
                    .isTrue();

            // Evaluate the captured pre-renewal metadata after verifying the issuance and history.
            final boolean metadataMatchesRotatedKey = renewalMetadata.verify(rotatedKey);
            final boolean metadataMatchesOriginalKey = renewalMetadata.verify(originalKey);
            assertSoftly(softly -> {
                softly.assertThat(renewalMetadata.getHeader().getKeyID())
                        .as("Tenant metadata kid before collecting the renewal")
                        .isEqualTo(rotatedOverride.getVerificationMethod());
                softly.assertThat(metadataMatchesRotatedKey)
                        .as("Tenant metadata signature must match the rotated key before collecting the renewal")
                        .isTrue();
                softly.assertThat(metadataMatchesOriginalKey)
                        .as("Tenant metadata must stop using the completed offer's signing key")
                        .isFalse();
            });
        } finally {
            for (var expectation : expectations) {
                mockServerClient.clear(expectation.getId());
            }
        }
    }

    private ConfigurationOverride signingOverride(final IssuerConfig identity) {
        return new ConfigurationOverride()
                .issuerDid(identity.getIssuerDid())
                .verificationMethod(identity.getIssuerAssertKeyId());
    }

    private SignedJWT signedMetadata(final URI metadataUri) throws ParseException {
        return SignedJWT.parse(restClient.get().uri(metadataUri).header(ACCEPT, "application/jwt")
                .retrieve().body(String.class));
    }

    private SignedJWT publishedStatusList(final String statusListUri) throws ParseException {
        final String path = URI.create(statusListUri).getPath();
        final String registryId = path.substring(path.lastIndexOf('/') + 1).replaceFirst("\\.jwt$", "");
        final var updates = mockServerClient.retrieveRecordedRequests(request()
                .withMethod("PUT")
                .withPath("/api/v[12]/status/business-entities/[^/]+/status-list-entries/" + Pattern.quote(registryId)));
        assertThat(updates)
                .as("Credential Issuer publications for status list %s", registryId)
                .isNotEmpty();
        final String body = updates[updates.length - 1].getBodyAsString();
        final String jwt = body.contains(".")
                ? body
                : new String(Base64.getDecoder().decode(body), StandardCharsets.UTF_8);
        return SignedJWT.parse(jwt);
    }

    @SuppressWarnings("PMD.AvoidInstantiatingObjectsInLoops") // Each offer row has its own override.
    private Map<UUID, ConfigurationOverride> offerOverrides(final UUID managementId) throws SQLException {
        final String schema = currentIssuer.imageConfig().getDbSchema();
        final String sql = """
                SELECT id,
                       configuration_override ->> 'issuerDid',
                       configuration_override ->> 'verificationMethod',
                       configuration_override ->> 'keyId',
                       configuration_override ->> 'keyPin'
                FROM %s.credential_offer
                WHERE credential_management_id = ?
                """.formatted(schema);
        try (var statement = connection.prepareStatement(sql)) {
            statement.setObject(1, managementId);
            try (var result = statement.executeQuery()) {
                final Map<UUID, ConfigurationOverride> overrides = new HashMap<>();
                while (result.next()) {
                    overrides.put(result.getObject(1, UUID.class), new ConfigurationOverride()
                            .issuerDid(result.getString(2))
                            .verificationMethod(result.getString(3))
                            .keyId(result.getString(4))
                            .keyPin(result.getString(5)));
                }
                return overrides;
            }
        }
    }
}
