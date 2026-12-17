package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

@UseIssuers(IssuerVariant.CRYPTO_AGILITY)
@UseWallet(dpop = true, encryption = true)
class Ed25519HolderInteroperabilityE2ETest extends BaseTest {

    @ParameterizedTest(name = "Ed25519 holder with DPoP {0}")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1691",
            summary = "Issuer and Verifier support the same genuinely issued Ed25519 holder binding",
            description = """
                    Given a Credential Issuer and Verifier advertising Ed25519 for the holder proof and KB-JWT.
                    When the Wallet uses a single Ed25519 holder key in protected issuance and presentation,
                    while the Credential Issuer still signs the Credential with its configured ES256 key.
                    Then the unchanged issued Credential contains the proven holder public key, the Wallet selects
                    the requested disclosure and the Verifier returns the successful business result.
                    Spec: OID4VCI 1.0 sections 8.2, 8.3 and 12.2.4; OID4VP 1.0 Appendix B.3; RFC 9901 section 4.3.
                    Configuration extension: Ed25519 is explicitly advertised by these product images;
                    the Swiss issuance/verification Cryptography sections require ES256 for the baseline profile.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void holderAlgorithm_whenBothComponentsAdvertiseEd25519_thenGenuineCredentialCanBePresented(String dpopAlgorithm) throws Exception {
        assumeFalse("Ed25519".equals(dpopAlgorithm),
                "Issuer advertises only ES256 for DPoP and rejects Ed25519 at the token endpoint.");

        // Given
        wallet.useDpopAlgorithm(JWSAlgorithm.parse(dpopAlgorithm));
        wallet.setTrustedCredentialSigner(new TrustedWalletSigner(
                issuerConfig.getIssuerAssertKeyId(), issuerConfig.getKeyPair().getPublic()));
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final String configurationId = CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT;
        final var offer = issuerManager.createCredentialOffer(configurationId, claims);
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
        assertThat(entry.getIssuerMetadata().getCredentialConfigurationsSupported().get(configurationId)
                .getProofTypesSupported().get("jwt").getProofSigningAlgValuesSupported()).contains("Ed25519");
        final var holderKey = new OctetKeyPairGenerator(Curve.Ed25519).algorithm(JWSAlgorithm.Ed25519)
                .keyUse(KeyUse.SIGNATURE).keyID("ed25519-holder").generate();
        assertThat(entry.getToken().getTokenType())
                .isEqualTo("DPoP");
        assertThat(wallet.getDpopPublicKey().getAlgorithm().getName())
                .isEqualTo(dpopAlgorithm);
        assertThat(wallet.getDpopPublicKey().computeThumbprint())
                .isNotEqualTo(holderKey.computeThumbprint());
        entry.setCNonce(wallet.collectCNonce(entry));
        entry.setProofsFromJwt(List.of(JwtProof.ed25519(entry.getIssuerMetadata().getCredentialIssuer(),
                entry.getCNonce(), holderKey)));

        // When: collect the issued artifact without re-signing or replacing its holder binding.
        final String credential = wallet.getVerifiableCredentialFromIssuer(entry).getFirst();
        assertThat(SignedJWT.parse(entry.getLastRequestProofs().getFirst()).getHeader().getAlgorithm())
                .isEqualTo(JWSAlgorithm.Ed25519);
        CredentialResponseAssert.assertThat(entry.getCredentialResponse()).hasCode(200).isResponseEncrypted();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        assertThat(SignedJWT.parse(credential.split("~", 2)[0]).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(JWK.parse(JwtSupport.decodePayloadToJsonNode(credential.split("~", 2)[0])
                .path("cnf").path("jwk").toString()).toPublicJWK()).isEqualTo(holderKey.toPublicJWK());

        final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        assertThat(request.getClientMetadata().getVpFormatsSupported().getDcPlusSdJwt().getKbJwtAlgValues())
                .contains("Ed25519");
        final String presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        final int bindingStart = presentation.lastIndexOf('~') + 1;
        final String selected = presentation.substring(0, bindingStart);
        final var binding = SignedJWT.parse(presentation.substring(bindingStart));
        assertThat(binding.getHeader().getAlgorithm())
                .isEqualTo(JWSAlgorithm.Ed25519);
        assertThat(binding.verify(new Ed25519Verifier(holderKey.toPublicJWK())))
                .isTrue();
        SdJwtAssert.assertThat(selected).hasExactlyInAnyOrderDisclosures(Map.of("name", claims.get("name")));
        wallet.respondToVerification(request, presentation);

        // Then
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }
}
