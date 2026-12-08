package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialClaimsFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.Wallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HeldCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.jwk.JWK;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.security.interfaces.ECPublicKey;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.defaultDcqlQuery;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.BUSINESS_MULTIPLE_TYPES)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class MultipleBusinessCredentialTypesE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1693",
            summary = "Two holders complete separate business verifications for genuinely distinct credential types",
            description = """
                    Given Holder A receives both an employee and an identity credential with distinct VCTs,
                    and Holder B receives an independent employee credential.
                    When each Wallet selects its matching credential for a separate encrypted DCQL request.
                    Then each business result contains only its own requested data, with valid credentials
                    and all independent issuer management entries correctly issued.
                    Spec: OID4VCI sections 8.2, 8.3 and Appendix A.3; OID4VP sections 6.1, 6.4 and B.3.5;
                    Swiss verification profile section 6.1 (single credential per verification).
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void businessCredentialTypes_whenHoldersCollectIndependentOffers_thenEachMatchingQueryReturnsCorrectData() throws Exception {
        // Given
        final var employeeA = CredentialSubjectFixtures.completeEmployeeProfile();
        employeeA.put("name", "Synthetic Holder A");
        employeeA.put("job_title", "Synthetic employee role A");
        final var identityA = CredentialClaimsFixtures.createBaseProfile();
        identityA.put("name", "Synthetic Holder A");
        identityA.put("additional_info", "Synthetic identity attribute A");
        final var employeeB = CredentialSubjectFixtures.completeEmployeeProfile();
        employeeB.put("name", "Synthetic Holder B");
        employeeB.put("job_title", "Synthetic employee role B");

        final var offerAEmployee = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, employeeA);
        final var offerAIdentity = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_IDENTITY_PROFILE_SD_JWT, identityA);
        final var offerBEmployee = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, employeeB);
        final var otherWallet = newWallet();
        final var issuerTrust = new TrustedWalletSigner(issuerConfig.getIssuerAssertKeyId(),
                (ECPublicKey) issuerConfig.getKeyPair().getPublic());
        wallet.setTrustedIssuerMetadataSigner(issuerTrust);
        wallet.setTrustedCredentialSigner(issuerTrust);
        otherWallet.setTrustedIssuerMetadataSigner(issuerTrust);
        otherWallet.setTrustedCredentialSigner(issuerTrust);
        final var aEmployee = wallet.collectOffer(toUri(offerAEmployee.getOfferDeeplink()), 1);
        final var aIdentity = wallet.collectOffer(toUri(offerAIdentity.getOfferDeeplink()), 1);
        final var bEmployee = otherWallet.collectOffer(toUri(offerBEmployee.getOfferDeeplink()), 1);
        assertThat(List.of(offerAEmployee.getManagementId(), offerAIdentity.getManagementId(), offerBEmployee.getManagementId()))
                .doesNotHaveDuplicates();
        issuerManager.verifyStatus(offerAEmployee.getManagementId(), CredentialStatusType.ISSUED);
        issuerManager.verifyStatus(offerAIdentity.getManagementId(), CredentialStatusType.ISSUED);
        issuerManager.verifyStatus(offerBEmployee.getManagementId(), CredentialStatusType.ISSUED);

        final String employeeVct = aEmployee.getCredentialConfigurationSupported().get("vct").getAsString();
        final String identityVct = aIdentity.getCredentialConfigurationSupported().get("vct").getAsString();
        assertThat(employeeVct)
                .isNotBlank()
                .isNotEqualTo(identityVct);
        assertThat(identityVct)
                .isNotBlank();
        assertThat(bEmployee.getCredentialConfigurationSupported().get("vct").getAsString())
                .isEqualTo(employeeVct);

        // When and then: decision table for three independent, conformant single-credential requests.
        final List<HeldCredential> holderAInventory = List.of(aEmployee.heldCredential(0), aIdentity.heldCredential(0));
        final List<HeldCredential> holderBInventory = bEmployee.heldCredentials();
        final var verifierTrust = new TrustedWalletSigner(verifierConfig.getVerifierAuthKeyId(),
                JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString()).toECKey().toECPublicKey());
        final List<BusinessPresentation> presentations = List.of(
                new BusinessPresentation(wallet, aEmployee, holderAInventory, employeeVct, "job_title", employeeA),
                new BusinessPresentation(wallet, aIdentity, holderAInventory, identityVct, "additional_info", identityA),
                new BusinessPresentation(otherWallet, bEmployee, holderBInventory, employeeVct, "job_title", employeeB));
        for (final var row : presentations) {
            final var credentialPayload = JwtSupport.decodePayloadToJsonNode(row.entry().getVerifiableCredential(0).split("~", 2)[0]);
            assertThat(credentialPayload.path("vct").asString())
                    .isEqualTo(row.vct());
            final var query = defaultDcqlQuery(List.of(dcqlClaim("name"), dcqlClaim(row.attribute())), true);
            query.getCredentials().getFirst().getMeta().setVctValues(List.of(row.vct()));
            final var verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .dcqlQuery(query)
                    .jwtSecure().encrypted()
                    .createManagementResponse();
            final var request = row.wallet().getVerifiedVerificationRequest(verification.getVerificationDeeplink(), verifierTrust);
            final var selected = row.wallet().createMatchingPresentation(request, row.inventory());
            SdJwtAssert.assertThat(selected)
                    .hasExactlyInAnyOrderDisclosures(Map.of("name", row.claims().get("name"),
                            row.attribute(), row.claims().get(row.attribute())));
            assertThat(row.wallet().respondToVerifiedRequest(request, selected).getStatusCode().is2xxSuccessful())
                    .isTrue();
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
            assertThat(result.getWalletResponse().getDcqlResponse())
                    .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of(
                            "name", List.of(row.claims().get("name")),
                            row.attribute(), List.of(row.claims().get(row.attribute())))));
        }
    }

    private record BusinessPresentation(Wallet wallet, WalletBatchEntry entry, List<HeldCredential> inventory, String vct,
                                        String attribute, Map<String, Object> claims) { }
}
