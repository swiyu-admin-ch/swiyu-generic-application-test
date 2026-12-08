package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialClaimsFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class IssuerConfigurationSelectionE2ETest extends BaseTest {

    static Stream<Arguments> supportedConfigurations() {
        final var employee = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        employee.put("job_title", "Synthetic software engineer");

        final var identity = CredentialClaimsFixtures.createBaseProfile();
        identity.remove("portrait");
        identity.remove("degrees");
        identity.remove("favorite_numbers");
        identity.put("additional_info", "Synthetic identity attribute");

        return Stream.of(
                Arguments.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, employee,
                        "job_title", "years_of_experience"),
                Arguments.of(CredentialConfigurationFixtures.BOUND_IDENTITY_PROFILE_SD_JWT, identity,
                        "additional_info", "portrait"));
    }

    @ParameterizedTest(name = "Protected issuance for configuration {0}")
    @MethodSource("supportedConfigurations")
    @XrayTest(key = "EIDOMNI-1702",
            summary = "Advertised credential configuration preserves its own supplied and omitted attributes",
            description = """
                    Given a Business Issuer offer for one of two configured SD-JWT VC credential configurations,
                    including one optional scalar and omitting a different optional attribute.
                    When the Wallet collects the offer using its advertised credential configuration and protection.
                    Then the issued credential has the advertised format and VCT, preserves the supplied optional
                    attribute without inventing the omitted one, and a selective presentation returns the corresponding values.
                    Spec: OID4VCI 1.0 sections 4.1.1, 8.2, 8.3, 12.2.4 and Appendix A.3;
                    Swiss issuance profile sections 3.3.1, 8.2; RFC 9901 section 4.2.1.
                    The particular optional attributes are defined by the configured business credential schema.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void credentialConfiguration_whenValidOptionalClaimsAreSupplied_thenIssuedCredentialMatchesSelectedProfile(
            final String configurationId, final Map<String, Object> claims,
            final String suppliedOptional, final String omittedOptional) {
        // Given
        assertThat(claims)
                .containsKey(suppliedOptional)
                .doesNotContainKey(omittedOptional);
        final var offer = issuerManager.createCredentialOffer(configurationId, claims);

        // When
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);

        // Then
        assertThat(entry.getCredentialOffer().getCredentialConfiguraionId())
                .isEqualTo(configurationId);
        assertThat(entry.getIssuerMetadata().getCredentialConfigurationsSupported())
                .containsKey(configurationId);
        final var configuration = entry.getCredentialConfigurationSupported();
        assertThat(configuration.get("format").getAsString())
                .isEqualTo("dc+sd-jwt");
        final String advertisedVct = configuration.get("vct").getAsString();
        assertThat(advertisedVct)
                .isNotBlank();

        CredentialResponseAssert.assertThat(entry.getCredentialResponse())
                .hasCode(200)
                .isResponseEncrypted();
        assertThat(entry.getIssuedCredentials())
                .hasSize(1);
        final String credential = entry.getVerifiableCredential(0);
        SdJwtAssert.assertThat(credential)
                .hasType("dc+sd-jwt")
                .hasPayloadClaim("vct", advertisedVct)
                .hasDisclosure("name", claims.get("name"))
                .hasDisclosure(suppliedOptional, claims.get(suppliedOptional))
                .hasNotDisclosure(omittedOptional);
        assertThat(JwtSupport.decodePayloadToJsonNode(credential.split("~", 2)[0]).has(omittedOptional))
                .isFalse();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("name"), dcqlClaim(suppliedOptional)))
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of(
                        "name", List.of(claims.get("name")),
                        suppliedOptional, List.of(claims.get(suppliedOptional)))));
    }
}
