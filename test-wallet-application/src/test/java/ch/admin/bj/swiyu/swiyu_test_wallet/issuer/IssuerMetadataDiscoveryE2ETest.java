package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.security.interfaces.ECPublicKey;
import java.util.List;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
class IssuerMetadataDiscoveryE2ETest extends BaseTest {

    private static final MediaType APPLICATION_JWT = MediaType.parseMediaType("application/jwt");
    private static final String WELL_KNOWN = "/.well-known/openid-credential-issuer";

    @Test
    @XrayTest(key = "EIDOMNI-1703",
            summary = "Both supported discovery paths identify the same tenant in signed issuer metadata",
            description = """
                    Given a genuine tenant-specific credential offer.
                    When the Wallet discovers Credential Issuer Metadata using the Swiss appended path
                    and the supported inserted well-known path.
                    Then each signed document verifies with the configured issuer assertion key, matches the
                    exact credential issuer identifier, includes the Swiss profile header, and advertises the
                    same relevant capabilities as the unsigned discovery document.
                    Spec: OID4VCI 1.0 sections 12.2.2 through 12.2.4; Swiss issuance profile sections 12.2.2
                    (MUST appended, SHOULD inserted) and 12.2.3; Swiss anchor JWT validation; RFC 7515 section 5.2.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_W1_EXPOSE_OPENID_WELL_KNOWN_ENDPOINTS)
    void tenantMetadata_whenDiscoveredThroughBothSupportedPaths_thenSignedIdentityAndCapabilitiesAgree() throws Exception {
        // Given
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final var entry = wallet.createWalletBatchEntry();
        entry.receiveDeepLinkAndValidateIt(toUri(offer.getOfferDeeplink()));
        final URI identifier = entry.getIssuerUri();
        final URI appended = UriComponentsBuilder.fromUri(identifier).path(WELL_KNOWN).build().toUri();
        final URI inserted = UriComponentsBuilder.fromUri(identifier)
                .replacePath(WELL_KNOWN + identifier.getPath()).build().toUri();
        final var mapper = new ObjectMapper();

        // When
        final var jsonResponse = restClient.get()
                .uri(wallet.getIssuerContext().getContextualizedUri(appended))
                .accept(MediaType.APPLICATION_JSON)
                .retrieve()
                .toEntity(String.class);

        // Then
        assertThat(jsonResponse.getStatusCode().value())
                .isEqualTo(200);
        assertThat(jsonResponse.getHeaders().getContentType())
                .isEqualTo(MediaType.APPLICATION_JSON);
        final var unsigned = mapper.readTree(jsonResponse.getBody());
        assertThat(unsigned.path("credential_issuer").asString())
                .isEqualTo(identifier.toString());
        assertThat(unsigned.path("profile_version").asString())
                .isEqualTo("swiss-profile-issuance:1.0.0");

        final var signatureVerifier = new ECDSAVerifier((ECPublicKey) issuerConfig.getKeyPair().getPublic());
        final String configurationId = entry.getCredentialOffer().getCredentialConfiguraionId();
        assertThat(unsigned.path("credential_configurations_supported").path(configurationId).path("format").asString())
                .isEqualTo("dc+sd-jwt");

        for (final URI discoveryUri : List.of(appended, inserted)) {
            // When
            final var response = restClient.get()
                    .uri(wallet.getIssuerContext().getContextualizedUri(discoveryUri))
                    .accept(APPLICATION_JWT)
                    .retrieve()
                    .toEntity(String.class);

            // Then
            assertThat(response.getStatusCode().value())
                    .isEqualTo(200);
            assertThat(response.getHeaders().getContentType())
                    .isNotNull()
                    .matches(APPLICATION_JWT::includes);
            final SignedJWT signed = SignedJWT.parse(response.getBody());
            assertThat(signed.getHeader().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.ES256);
            assertThat(signed.getHeader().getType().getType())
                    .isEqualTo("openidvci-issuer-metadata+jwt");
            assertThat(signed.getHeader().getKeyID())
                    .isEqualTo(issuerConfig.getIssuerAssertKeyId());
            assertThat(signed.getHeader().getCustomParam("profile_version"))
                    .isEqualTo("swiss-profile-issuance:1.0.0");
            assertThat(signed.verify(signatureVerifier))
                    .isTrue();

            final var payload = mapper.readTree(signed.getPayload().toString());
            assertThat(payload.path("sub").asString())
                    .isEqualTo(identifier.toString());
            assertThat(payload.path("credential_issuer").asString())
                    .isEqualTo(identifier.toString());
            assertThat(payload.path("iat").asLong())
                    .isPositive();
            for (final String endpoint : List.of("credential_endpoint", "nonce_endpoint", "deferred_credential_endpoint")) {
                assertThat(payload.path(endpoint).asString())
                        .isNotBlank()
                        .isEqualTo(unsigned.path(endpoint).asString());
            }
            assertThat(payload.path("credential_request_encryption").path("encryption_required").asBoolean())
                    .isTrue();
            assertThat(payload.path("credential_response_encryption").path("encryption_required").asBoolean())
                    .isTrue();
            assertThat(payload.path("batch_credential_issuance").path("batch_size").asInt())
                    .isGreaterThanOrEqualTo(10);
            final var configuration = payload.path("credential_configurations_supported").path(configurationId);
            assertThat(configuration.path("format").asString())
                    .isEqualTo("dc+sd-jwt");
            assertThat(configuration.path("vct").asString())
                    .isNotBlank()
                    .isEqualTo(unsigned.path("credential_configurations_supported").path(configurationId).path("vct").asString());
        }
    }
}
