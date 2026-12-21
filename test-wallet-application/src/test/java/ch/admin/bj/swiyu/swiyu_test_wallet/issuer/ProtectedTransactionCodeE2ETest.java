package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.TransactionCodeConfig;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class ProtectedTransactionCodeE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1706",
            summary = "Transaction code issuance interoperates with protected credential collection and verification",
            description = """
                    Given the Business Issuer creates an offer requiring a six-digit transaction code.
                    When the Wallet receives the code separately and redeems the offer using DPoP and encrypted
                    credential collection, then presents a returned credential in an encrypted verification.
                    Then the issued credential has a valid status, the Issuer reaches ISSUED, and the Verifier reaches SUCCESS.
                    Spec: OID4VCI 1.0 sections 4.1.1, 6.1, 8.2 and 8.3; Swiss issuance profile sections 3.5, 6 and 8.2;
                    RFC 9449 section 6.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void transactionCode_whenWalletCollectsWithRequiredProtection_thenCredentialCanBeVerified() {
        // Given
        final var offer = issuerManager.createCredentialOfferWithTransactionCode(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        assertThat(offer.getTxCode())
                .matches("[0-9]{6}");
        final var entry = wallet.createWalletBatchEntry();
        entry.setTransactionCode(offer.getTxCode());

        // When
        wallet.collectOffer(entry, toUri(offer.getOfferDeeplink()), 1);

        // Then
        final var transactionCodeMetadata = entry.getCredentialOffer().getTransactionCodeMetadata();
        assertThat(transactionCodeMetadata.get("length").getAsInt())
                .isEqualTo(6);
        assertThat(entry.getToken().getTokenType())
                .isEqualTo("DPoP");
        CredentialResponseAssert.assertThat(entry.getCredentialResponse())
                .hasCode(200)
                .hasNotTransactionId()
                .isResponseEncrypted();
        SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                .hasBatchSize(1);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
    }

    @Test
    @XrayTest(key = "EIDOMNI-1807",
            summary = "Text transaction code with custom length interoperates with protected credential collection and verification",
            description = """
                    Given the Business Issuer creates an offer requiring a text transaction code with a custom length.
                    When the Wallet receives the alphanumeric code separately and redeems the offer using DPoP and encrypted
                    credential collection, then presents a returned credential in an encrypted verification.
                    Then the offer advertises the text input mode and configured length, the issued credential has a valid
                    status, the Issuer reaches ISSUED, and the Verifier reaches SUCCESS.
                    Spec: OID4VCI 1.0 §4.1.1, §6.1, §8.2, §8.3; Swiss issuance profile §3.5, §6, §8.2; RFC 9449 §6.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void textTransactionCode_whenWalletCollectsWithRequiredProtection_thenCredentialCanBeVerified() {
        // Given
        final int length = 8;
        final var offer = issuerManager.createCredentialOfferWithTransactionCode(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                new TransactionCodeConfig()
                        .useTxCode(true)
                        .length(length)
                        .inputMode(TransactionCodeConfig.InputModeEnum.TEXT)
                        .description("Enter the alphanumeric code sent by e-mail"));
        assertThat(offer.getTxCode())
                .as("text transaction code returned to the Business Issuer")
                .matches("^[A-Za-z0-9]{%d}$".formatted(length));
        assertThat(offer.getTxCode())
                .as("text transaction code is not restricted to digits")
                .containsPattern("[A-Za-z]");
        final var entry = wallet.createWalletBatchEntry();
        entry.setTransactionCode(offer.getTxCode());

        // When
        wallet.collectOffer(entry, toUri(offer.getOfferDeeplink()), 1);

        // Then
        final var transactionCodeMetadata = entry.getCredentialOffer().getTransactionCodeMetadata();
        assertThat(transactionCodeMetadata.get("input_mode").getAsString())
                .isEqualTo("text");
        assertThat(transactionCodeMetadata.get("length").getAsInt())
                .isEqualTo(length);
        assertThat(entry.getToken().getTokenType())
                .isEqualTo("DPoP");
        CredentialResponseAssert.assertThat(entry.getCredentialResponse())
                .hasCode(200)
                .hasNotTransactionId()
                .isResponseEncrypted();
        SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                .hasBatchSize(1);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
    }
}
