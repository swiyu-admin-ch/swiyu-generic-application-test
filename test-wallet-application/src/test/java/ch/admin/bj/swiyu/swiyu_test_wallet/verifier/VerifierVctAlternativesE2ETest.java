package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.DcqlCredentialMetaDto;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.defaultDcqlQuery;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierVctAlternativesE2ETest extends BaseTest {

    @ParameterizedTest(name = "Matching VCT comes first: {0}")
    @ValueSource(booleans = {false, true})
    @XrayTest(key = "EIDOMNI-1717",
            summary = "Single matching SD-JWT VC satisfies a query with alternative allowed VCTs",
            description = """
                    Given the Wallet holds a valid SD-JWT VC and the Verifier requests one credential of either of
                    two allowed types, with the genuine type first or second.
                    When the Wallet selects its matching credential and discloses only the requested name.
                    Then the signed query preserves both permitted types and the encrypted presentation succeeds,
                    returning exactly the requested name without unrequested claims.
                    Spec: OID4VP 1.0 sections 6.1, 6.4.1, 8.1, Appendix B.3.5;
                    Swiss verification profile sections 6.1 and 8.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void dcqlQuery_whenOneCredentialMatchesEitherAllowedVct_thenPresentationSucceeds(final boolean matchingFirst) {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final String issuedVct = JwtSupport.decodePayloadToJsonNode(entry.getVerifiableCredential(0).split("~", 2)[0])
                .path("vct").asString();
        final String otherVct = "https://credentials.example/synthetic-alternative";
        assertThat(issuedVct)
                .isNotBlank()
                .isNotEqualTo(otherVct);
        final List<String> allowed = matchingFirst ? List.of(issuedVct, otherVct) : List.of(otherVct, issuedVct);
        final var query = defaultDcqlQuery(List.of(dcqlClaim("name")), true);
        query.getCredentials().getFirst().meta(new DcqlCredentialMetaDto().vctValues(allowed));
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .dcqlQuery(query)
                .jwtSecure()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        assertThat(request.getDcqlQuery().getCredentials())
                .singleElement()
                .satisfies(credential -> {
                    assertThat(credential.getMeta().getVctValues())
                            .containsExactlyElementsOf(allowed)
                            .contains(issuedVct);
                    assertThat(credential.getFormat())
                            .isEqualTo("dc+sd-jwt");
                });

        // When the Wallet presents its one matching credential
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        SdJwtAssert.assertThat(presentation)
                .hasDisclosure("name", claims.get("name"))
                .hasNotDisclosure("job_title")
                .hasExactlyInAnyOrderDisclosures(Map.of("name", claims.get("name")));
        wallet.respondToVerification(request, presentation);

        // Then
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }
}
