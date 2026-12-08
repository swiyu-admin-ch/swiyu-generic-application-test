package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CreateCredentialOfferRequest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialOfferMetadataDto;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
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

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class BusinessExpiryDateE2ETest extends BaseTest {

    @ParameterizedTest(name = "Business expiry date relative to today: {0} days")
    @ValueSource(ints = {-1, 0, 1})
    @XrayTest(key = "EIDOMNI-1685",
            summary = "Business expiry date remains distinct from technical credential validity",
            description = """
                    Given a technically valid credential whose business expiry_date is yesterday, today or tomorrow.
                    When the Business Verifier requests the name and business expiry_date in a normal verification.
                    Then expiry_date is a selective Disclosure, exp remains a non-disclosable registered claim,
                    and the valid technical verification returns the actual requested business date for
                    the configured business policy to evaluate. No technically expired credential is presented.
                    Spec: Swiss VC profile section 3.2.2.2 (business versus technical expiry);
                    RFC 7519 sections 4.1.4 and 4.1.5; issuer README UTC validity rounding.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void businessExpiry_whenRequestedDateCrossesDayBoundary_thenTechnicalValidityAndBusinessDataStayDistinct(
            final int dayOffset) {
        // Given: stable UTC date partitions, while the technical validity spans all three.
        final LocalDate referenceDay = LocalDate.now(ZoneOffset.UTC);
        final String businessDate = referenceDay.plusDays(dayOffset).toString();
        final Instant validFrom = referenceDay.minusDays(1).atTime(12, 0).toInstant(ZoneOffset.UTC);
        final Instant validUntil = referenceDay.plusDays(7).atTime(12, 0).toInstant(ZoneOffset.UTC);
        final Instant expectedStart = validFrom.truncatedTo(ChronoUnit.DAYS);
        final Instant expectedEnd = validUntil.truncatedTo(ChronoUnit.DAYS).plus(1, ChronoUnit.DAYS).minusSeconds(1);
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        claims.put("expiry_date", businessDate);
        final var request = new CreateCredentialOfferRequest()
                .metadataCredentialSupportedId(List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT))
                .credentialSubjectData(claims)
                .credentialMetadata(new CredentialOfferMetadataDto().deferred(false))
                .statusLists(List.of(getCurrentStatusList().getStatusRegistryUrl()))
                .credentialValidFrom(validFrom)
                .credentialValidUntil(validUntil);
        final var offer = issuerManager.createCredential(request);

        // When
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);

        // Then
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        final String credential = entry.getVerifiableCredential(0);
        final var payload = JwtSupport.decodePayloadToJsonNode(credential.split("~", 2)[0]);
        assertThat(payload.path("nbf").asLong())
                .isEqualTo(expectedStart.getEpochSecond());
        assertThat(payload.path("exp").asLong())
                .isEqualTo(expectedEnd.getEpochSecond());
        assertThat(Instant.now())
                .isBetween(expectedStart, expectedEnd);
        assertThat(payload.has("expiry_date"))
                .isFalse();
        SdJwtAssert.assertThat(credential)
                .hasDisclosure("expiry_date", businessDate)
                .hasNotDisclosure("exp");

        // When the business requests the business date for its own decision.
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("name"), dcqlClaim("expiry_date")))
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var verificationRequest = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, verificationRequest);
        wallet.respondToVerification(verificationRequest, presentation);

        // Then: SUCCESS describes cryptographic and requested-claim verification, not business expiry policy.
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of(
                        "name", List.of(claims.get("name")),
                        "expiry_date", List.of(businessDate))));
    }
}
