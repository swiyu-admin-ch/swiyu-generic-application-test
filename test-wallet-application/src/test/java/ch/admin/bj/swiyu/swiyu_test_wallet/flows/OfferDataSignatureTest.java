package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.did_signing.DidSigningFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.HttpClientErrorException;

import java.text.ParseException;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class OfferDataSignatureTest extends BaseTest {

    @Autowired
    private IssuerRuntimeFactory issuers;

    @AfterEach
    void restoreDefaultStatusList() {
        mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
    }

    @ParameterizedTest(name = "Business Issuer {0}")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1782",
            summary = "The Issuer checks signed subject data against the Business Issuer key set",
            description = """
                    Given mandatory signed offer data and a separate Business Issuer key.
                    When the Business Issuer submits valid signed claims and controls with an unknown key or wrong signature.
                    Then only the trusted claims produce an offer and a credential containing those claims.
                    Deviation: The invalid inputs are local test data signed outside the configured key set.
                    Spec: Issuer data integrity configuration, RFC 7515 §5.2.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    void offerData_whenSignaturesAreRequired_thenOnlyTrustedClaimsAreIssued(final String algorithm) throws Exception {
        // Given
        final var trusted = businessKey(algorithm);
        final var other = businessKey(algorithm);
        final var subject = CredentialSubjectFixtures.completeEmployeeProfile();
        final var signed = signSubject(subject, trusted, trusted.getKeyID());
        assertThat(JdkSignature.verifies(signed, trusted.toPublicJWK())).isTrue();
        final var image = IssuerVariant.COMPLETE.imageConfig(issuerImageConfig);
        image.setSurname("signed_data_" + UUID.randomUUID().toString().substring(0, 8));
        final var issuer = issuers.start(new IssuerRuntimeFactory.StartRequest(IssuerVariant.COMPLETE,
                DidSigningFixtures.issuerIdentity(algorithm, algorithm), image,
                image.getBaseImage() + ":" + image.getImageTag(),
                IssuerMetadataFixtures.credentialSigningMetadata(algorithm), null), new JWKSet(trusted.toPublicJWK()).toString());
        try (var _ = issuer.container()) {
            final var signer = new TrustedWalletSigner(issuer.config().getIssuerAssertKeyId(),
                    issuer.config().getKeyPair().getPublic());
            wallet.useIssuer(issuer);
            wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
            wallet.setTrustedIssuerMetadataSigner(signer);
            wallet.setTrustedCredentialSigner(signer);

            // When
            final var response = submit(issuer, signed);
            assertThat(response.getStatusCode().value()).isEqualTo(200);
            final var offer = response.getBody();
            assertThat(offer).isNotNull();
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);

            // Then
            SdJwtBatchAssert.assertThat(entry.getIssuedCredentials()).hasBatchSize(1)
                    .allHaveExactlyInAnyOrderDisclosures(subject);
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
            final var unknown = signSubject(subject, other, other.getKeyID());
            final var mismatch = signSubject(subject, other, trusted.getKeyID());
            assertThat(JdkSignature.verifies(mismatch, trusted.toPublicJWK())).isFalse();
            ApiErrorAssert.assertThat(assertThrows(HttpClientErrorException.class, () -> submit(issuer, unknown)))
                    .hasStatus(400).containsDetail("No matching key found");
            ApiErrorAssert.assertThat(assertThrows(HttpClientErrorException.class, () -> submit(issuer, mismatch)))
                    .hasStatus(400).containsDetail("JWT signature verification failed");
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        }
    }

    private JWK businessKey(final String algorithm) throws JOSEException {
        final var id = UUID.randomUUID().toString();
        return "ES256".equals(algorithm)
                ? new ECKeyGenerator(Curve.P_256).keyID(id).algorithm(JWSAlgorithm.ES256).generate()
                : new OctetKeyPairGenerator(Curve.Ed25519).keyID(id).algorithm(JWSAlgorithm.Ed25519).generate();
    }

    private SignedJWT signSubject(final Map<String, Object> subject, final JWK key, final String kid)
            throws JOSEException, ParseException {
        final var header = new JWSHeader.Builder(JWSAlgorithm.parse(key.getAlgorithm().getName())).keyID(kid).build();
        final var jwt = new SignedJWT(header, JWTClaimsSet.parse(subject));
        jwt.sign(key instanceof ECKey ec ? new ECDSASigner(ec) : new Ed25519Signer(key.toOctetKeyPair()));
        return jwt;
    }

    private ResponseEntity<CredentialWithDeeplinkResponse> submit(final IssuerHandle issuer, final SignedJWT subject) {
        // The generated request DTO only models the map variant of credential_subject_data.
        final var body = JsonConverter.toJsonString(Map.of(
                "metadata_credential_supported_id", List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT),
                "credential_subject_data", subject.serialize(),
                "credential_metadata", Map.of("deferred", false),
                "status_lists", List.of(issuer.statusList().getStatusRegistryUrl()),
                "offer_validity_seconds", 86400));
        return issuer.manager().getCredentialApi().getApiClient().getRestClient().post()
                .uri(issuer.config().getIssuerServiceUrl() + "/management/api/credentials")
                .contentType(MediaType.APPLICATION_JSON).accept(MediaType.APPLICATION_PROBLEM_JSON, MediaType.APPLICATION_JSON)
                .body(body).retrieve().toEntity(CredentialWithDeeplinkResponse.class);
    }
}
