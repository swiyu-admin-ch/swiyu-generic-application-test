package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialInfoResponse;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.KeyAttestation;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.text.ParseException;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_ANY_KEY_ATTESTATION_REQUIRED_SD_JWT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;

@UseWallet(dpop = true, encryption = true)
@Tag(ReportingTags.HAPPY_PATH)
@Tag(ReportingTags.UCI_C2_GET_THE_CURRENT_STATUS_OF_AN_OFFER)
@Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
@Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
class DeferredOfferKeyAttestationTest extends BaseTest {

    private static Stream<Arguments> credentialConfigurations() {
        return Stream.of(
                Arguments.of(BOUND_EXAMPLE_SD_JWT, Optional.empty()),
                Arguments.of(UNIVERSITY_EXAMPLE_ANY_KEY_ATTESTATION_REQUIRED_SD_JWT, Optional.of(KeyAttestation.LEVEL_HIGH)),
                Arguments.of(UNIVERSITY_EXAMPLE_ANY_KEY_ATTESTATION_REQUIRED_SD_JWT, Optional.of(KeyAttestation.LEVEL_ENHANCED_BASIC)),
                Arguments.of(UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT, Optional.of(KeyAttestation.LEVEL_HIGH))
        );
    }

    @ParameterizedTest(name = "[{index}] deferred offer for {0}, key storage {1}")
    @MethodSource("credentialConfigurations")
    @XrayTest(
            key = "EIDOMNI-1615",
            summary = "Business Issuer receives the validated key attestation for a deferred offer",
            description = """
                    Given a deferred Credential Offer for a bound credential with or without a key attestation requirement.
                    When the Wallet sends a valid JWT key proof, including a trusted attestation if the configuration requires one.
                    Then the Credential Issuer accepts the request and the Issuer Management API returns the attestation for that offer only in the attested case.
                    Spec: OID4VCI 1.0 §8.2, §12.2.4 and Appendices D.1 and F.1. Swiss issuance profile §8.2 and Appendix D.1.
                    Business Issuer response contract: EIDOMNI-1615.
                    """)
    @Disabled("Bug ticket : EIDOMNI-1595")
    void deferredOffer_whenWalletSubmitsValidProof_thenBusinessIssuerReceivesApplicableAttestation(
            final String credentialConfigurationId, final Optional<String> keyStorage) {
        // Given
        final CredentialWithDeeplinkResponse offer = issuerManager.createDeferredCredentialOffer(credentialConfigurationId);
        final CredentialInfoResponse initialOfferInfo = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());
        assertThat(initialOfferInfo.getKeyAttestations())
                .as("Attestations before the Wallet provides any proof")
                .isNullOrEmpty();
        final WalletBatchEntry entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
        entry.setCNonce(wallet.collectCNonce(entry));
        final ECKey holderPublicKey = entry.getHolderPublicKeys().getFirst();
        final Optional<String> keyAttestation = keyStorage.map(level ->
                KeyAttestation.forKey(holderPublicKey, entry.getCNonce())
                        .signedBy(mockAttestationAuthority.getSigningPrivateKey(), mockAttestationAuthority.getKid(),
                                mockAttestationAuthority.getIssuerClaim())
                        .withKeyStorage(level)
                        .build());
        final JwtProof holderProof = JwtProof.builder()
                .credentialIssuerURI(entry.getIssuerMetadata().getCredentialIssuer())
                .cNonce(entry.getCNonce())
                .keyPair(entry.getHolderKeyPairs().getFirst())
                .publicJwk(holderPublicKey)
                .keyAttestation(keyAttestation.orElse(null))
                .build();
        entry.setProofsFromJwt(List.of(holderProof));

        // When
        final CredentialResponse response = wallet.postCredentialRequest(entry);
        final CredentialInfoResponse offerInfo = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());

        // Then
        CredentialResponseAssert.assertThat(response)
                .hasCode(202);
        assertThat(entry.getTransactionId())
                .isNotNull();
        assertThat(offerInfo.getStatus())
                .isEqualTo(CredentialStatusType.DEFERRED);
        final List<String> reportedAttestations = Objects.requireNonNullElse(offerInfo.getKeyAttestations(), List.of());
        final List<String> expectedAttestations = keyAttestation.stream()
                .map(DeferredOfferKeyAttestationTest::decodedAttestation)
                .toList();
        assertThat(reportedAttestations)
                .as("Validated attestations returned by the Issuer Management API for the deferred offer")
                .containsExactlyElementsOf(expectedAttestations);
    }

    private static String decodedAttestation(final String compactAttestation) {
        final SignedJWT attestation = JwtSupport.parse(compactAttestation);
        try {
            return attestation.getHeader() + "." + attestation.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new IllegalArgumentException("Could not read claims from the test key attestation", e);
        }
    }
}
