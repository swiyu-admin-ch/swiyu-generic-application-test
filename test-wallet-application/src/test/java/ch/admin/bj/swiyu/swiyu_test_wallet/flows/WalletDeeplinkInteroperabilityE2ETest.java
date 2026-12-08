package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.jwk.JWK;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class WalletDeeplinkInteroperabilityE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1701",
            summary = "Wallet collects through the alternate offer scheme and presents using reordered request parameters",
            description = """
                    Given a genuine Credential Offer and a signed Authorization Request by reference.
                    When the Wallet receives the same offer using openid-credential-offer and receives the same
                    request URI before the client identifier.
                    Then issuance and selective presentation succeed with the original protocol values.
                    Spec: OID4VCI section 4.1.2; Swiss issuance profile section 4.1.2;
                    OID4VP section 5.1 and Swiss verification profile section 5.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void deeplinks_whenEquivalentUriEncodingsAreUsed_thenCredentialIsIssuedAndVerified() throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var offerParameters = PathSupport.splitQuery(URI.create(offer.getOfferDeeplink()));
        final var equivalentOffer = URI.create("openid-credential-offer://?credential_offer=" + encode(offerParameters.get("credential_offer")));

        final var trustedIssuer = new TrustedWalletSigner(issuerConfig.getIssuerAssertKeyId(),
                (ECPublicKey) issuerConfig.getKeyPair().getPublic());
        wallet.setTrustedIssuerMetadataSigner(trustedIssuer);
        wallet.setTrustedCredentialSigner(trustedIssuer);

        // When
        final var entry = wallet.collectOffer(equivalentOffer, 1);
        assertThat(entry.getIssuerMetadata().getCredentialIssuer())
                .isEqualTo(entry.getCredentialOffer().getCredentialIssuerUriAsString());
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var requestParameters = PathSupport.splitQuery(URI.create(verification.getVerificationDeeplink()));
        final var reordered = "swiyu-verify://?request_uri=" + encode(requestParameters.get("request_uri"))
                + "&client_id=" + encode(requestParameters.get("client_id"));
        final var verifierTrust = new TrustedWalletSigner(verifierConfig.getVerifierAuthKeyId(),
                JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString()).toECKey().toECPublicKey());
        final var request = wallet.getVerifiedVerificationRequest(reordered, verifierTrust);
        final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());
        SdJwtAssert.assertThat(presentation)
                .hasKeyBindingAudience(request.request().getClientId());
        assertThat(wallet.respondToVerifiedRequest(request, presentation).getStatusCode().is2xxSuccessful())
                .isTrue();

        // Then
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
