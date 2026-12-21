package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CreateCredentialOfferRequest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialOfferMetadataDto;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;

import java.text.ParseException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseWallet(dpop = true, encryption = true)
class DeferredCredentialValidityTest extends BaseTest {

    private static final String VALID_FROM = "credential_valid_from";
    private static final String VALID_UNTIL = "credential_valid_until";
    private static final Instant TODAY_UTC = Instant.now().truncatedTo(ChronoUnit.DAYS);
    private static final Instant INITIAL_VALID_FROM = TODAY_UTC.plus(2, ChronoUnit.DAYS);
    private static final Instant INITIAL_VALID_UNTIL = TODAY_UTC.plus(30, ChronoUnit.DAYS);

    private static Stream<Arguments> initialValidityDates() {
        final Instant todayUtc = Instant.now().truncatedTo(ChronoUnit.DAYS);
        return Stream.of(
                Arguments.of(null, null),
                Arguments.of(todayUtc.minus(10, ChronoUnit.DAYS), todayUtc.plus(30, ChronoUnit.DAYS)));
    }

    @ParameterizedTest(name = "EIDOMNI-1613 — initial validity from {0} to {1}")
    @MethodSource("initialValidityDates")
    @XrayTest(
            key = "EIDOMNI-1613",
            summary = "Credential Issuer applies validity dates updated when a deferred offer becomes READY",
            description = """
                    Given a Wallet holding a deferred transaction for an offer created with or without validity dates.
                    When the Business Issuer updates both validity dates and the credential subject data in the same PATCH.
                    Then the offer becomes READY and every SD-JWT VC collected by the Wallet has nbf and exp derived
                    from the PATCH dates using UTC day rounding, along with the updated subject data.
                    Spec: EIDOMNI-1613 (Issuer Management API), OID4VCI 1.0 §8.3 and §9.2,
                    Swiss issuance profile §9, RFC 7519 §4.1.4 and §4.1.5.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    void deferredCredential_whenValidityDatesArePatched_thenWalletReceivesUpdatedValidity(
            final Instant initialValidFrom, final Instant initialValidUntil) throws ParseException, InterruptedException {
        // Given
        final Instant todayUtc = Instant.now().truncatedTo(ChronoUnit.DAYS);
        final Instant firstValidFrom = todayUtc.minus(2, ChronoUnit.DAYS).plus(10, ChronoUnit.HOURS);
        final Instant firstValidUntil = todayUtc.plus(7, ChronoUnit.DAYS).plus(15, ChronoUnit.HOURS);
        final Instant updatedValidFrom = firstValidFrom.plus(1, ChronoUnit.DAYS);
        final Instant updatedValidUntil = firstValidUntil.plus(2, ChronoUnit.DAYS);
        final var initialClaims = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        final var updatedClaims = CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile();
        updatedClaims.put(CredentialSubjectFixtures.TEXT_MANDATORY_CLAIM_KEY, "Updated employee name");

        final var request = new CreateCredentialOfferRequest()
                .metadataCredentialSupportedId(List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT))
                .credentialMetadata(new CredentialOfferMetadataDto().deferred(true))
                .credentialSubjectData(initialClaims)
                .statusLists(List.of(getCurrentStatusList().getStatusRegistryUrl()))
                .credentialValidFrom(initialValidFrom)
                .credentialValidUntil(initialValidUntil);
        final var offer = issuerManager.createCredential(request);
        final var entry = wallet.collectTransactionIdFromDeferredOffer(toUri(offer.getOfferDeeplink()));
        final var deferredResponse = entry.getCredentialResponse();
        CredentialResponseAssert.assertThat(deferredResponse)
                .hasCode(202)
                .hasInterval();
        assertThat(entry.getTransactionId())
                .isNotNull();
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);

        // When: both validity dates and subject data are updated while issuance remains deferred
        final var firstUpdate = issuerManager.updateCredentialForDeferredFlowV2(offer.getManagementId(), Map.of(
                "deferred_offer_ready", false,
                "credential_subject_data", updatedClaims,
                "credential_valid_from", firstValidFrom.toString(),
                "credential_valid_until", firstValidUntil.toString()));
        assertThat(firstUpdate.getStatus())
                .isEqualTo(CredentialStatusType.DEFERRED);
        final var firstOffer = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());
        assertThat(firstOffer.getCredentialValidFrom())
                .isEqualTo(firstValidFrom);
        assertThat(firstOffer.getCredentialValidUntil())
                .isEqualTo(firstValidUntil);

        // Update the start date only; an explicit null preserves the end date.
        final Map<String, Object> startUpdate = new HashMap<>();
        startUpdate.put("deferred_offer_ready", false);
        startUpdate.put("credential_valid_from", updatedValidFrom.toString());
        startUpdate.put("credential_valid_until", null);
        assertThat(issuerManager.updateCredentialForDeferredFlowV2(offer.getManagementId(), startUpdate).getStatus())
                .isEqualTo(CredentialStatusType.DEFERRED);
        final var offerAfterStartUpdate = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());
        assertThat(offerAfterStartUpdate.getCredentialValidFrom())
                .isEqualTo(updatedValidFrom);
        assertThat(offerAfterStartUpdate.getCredentialValidUntil())
                .isEqualTo(firstValidUntil);

        // Update the end date only; an explicit null preserves the start date.
        final Map<String, Object> endUpdate = new HashMap<>();
        endUpdate.put("deferred_offer_ready", false);
        endUpdate.put("credential_valid_from", null);
        endUpdate.put("credential_valid_until", updatedValidUntil.toString());
        assertThat(issuerManager.updateCredentialForDeferredFlowV2(offer.getManagementId(), endUpdate).getStatus())
                .isEqualTo(CredentialStatusType.DEFERRED);
        final var offerAfterEndUpdate = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());
        assertThat(offerAfterEndUpdate.getCredentialValidFrom())
                .isEqualTo(updatedValidFrom);
        assertThat(offerAfterEndUpdate.getCredentialValidUntil())
                .isEqualTo(updatedValidUntil);

        // Mark the offer READY without replacing either validity date.
        final Map<String, Object> readyUpdate = new HashMap<>();
        readyUpdate.put("deferred_offer_ready", true);
        readyUpdate.put("credential_valid_from", null);
        readyUpdate.put("credential_valid_until", null);
        final var update = issuerManager.updateCredentialForDeferredFlowV2(offer.getManagementId(), readyUpdate);

        // Then
        assertThat(update.getStatus())
                .isEqualTo(CredentialStatusType.READY);
        TimeUnit.SECONDS.sleep(deferredResponse.getBody().get("interval").getAsLong());
        CredentialResponseAssert.assertThat(wallet.getCredentialFromTransactionId(entry))
                .hasCode(200);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);

        final var credentials = entry.getIssuedCredentials();
        SdJwtBatchAssert.assertThat(credentials)
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .allHaveExactlyInAnyOrderDisclosures(updatedClaims);
        final Instant expectedNotBefore = updatedValidFrom.truncatedTo(ChronoUnit.DAYS);
        final Instant expectedExpiration = updatedValidUntil.truncatedTo(ChronoUnit.DAYS)
                .plus(1, ChronoUnit.DAYS)
                .minusSeconds(1);
        for (final String sdJwt : credentials) {
            final var claims = SignedJWT.parse(sdJwt.split("~", 2)[0]).getJWTClaimsSet();
            assertThat(claims.getNotBeforeTime())
                    .as("nbf in the issued SD-JWT VC")
                    .isEqualTo(Date.from(expectedNotBefore));
            assertThat(claims.getExpirationTime())
                    .as("exp in the issued SD-JWT VC")
                    .isEqualTo(Date.from(expectedExpiration));
        }
    }

    private static Stream<Arguments> invalidValidityUpdates() {
        final String validFrom = TODAY_UTC.plus(5, ChronoUnit.DAYS).toString();
        final String earlierValidUntil = TODAY_UTC.plus(3, ChronoUnit.DAYS).toString();
        return Stream.of(
                Arguments.of("validity period already expired", true,
                        Map.of(VALID_FROM, TODAY_UTC.minus(7, ChronoUnit.DAYS).toString(),
                                VALID_UNTIL, TODAY_UTC.minus(1, ChronoUnit.DAYS).toString())),
                Arguments.of("valid from after valid until", true,
                        Map.of(VALID_FROM, validFrom, VALID_UNTIL, earlierValidUntil)),
                Arguments.of("valid from after stored valid until", true,
                        Map.of(VALID_FROM, INITIAL_VALID_UNTIL.plus(1, ChronoUnit.DAYS).toString())),
                Arguments.of("valid until before stored valid from", true,
                        Map.of(VALID_UNTIL, INITIAL_VALID_FROM.minus(1, ChronoUnit.DAYS).toString())),
                Arguments.of("reversed validity without marking ready", false,
                        Map.of(VALID_FROM, validFrom, VALID_UNTIL, earlierValidUntil)));
    }

    @ParameterizedTest(name = "EIDOMNI-1721 — {0}")
    @MethodSource("invalidValidityUpdates")
    @XrayTest(
            key = "EIDOMNI-1721",
            summary = "Credential Issuer rejects invalid deferred credential validity updates",
            description = """
                    Given a Wallet holding a deferred transaction for an offer with existing validity dates.
                    When the Business Issuer patches the offer with an expired validity period
                    or a validity start after the effective validity end.
                    Then the Credential Issuer answers HTTP 400, preserves both original validity dates,
                    and the Wallet's transaction remains deferred.
                    Spec: EIDOMNI-1540 (Issuer Management API), OID4VCI 1.0 §9.2, RFC 7519 §4.1.4 and §4.1.5.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    void deferredOffer_whenValidityUpdateIsInvalid_thenRejectedWithoutChangingOffer(
            final String scenario, final boolean ready, final Map<String, Object> invalidDates) throws InterruptedException {
        // Given
        final var request = new CreateCredentialOfferRequest()
                .metadataCredentialSupportedId(List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT))
                .credentialMetadata(new CredentialOfferMetadataDto().deferred(true))
                .credentialSubjectData(CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile())
                .statusLists(List.of(getCurrentStatusList().getStatusRegistryUrl()))
                .credentialValidFrom(INITIAL_VALID_FROM)
                .credentialValidUntil(INITIAL_VALID_UNTIL);
        final var offer = issuerManager.createCredential(request);
        final var entry = wallet.collectTransactionIdFromDeferredOffer(toUri(offer.getOfferDeeplink()));
        final var deferredResponse = entry.getCredentialResponse();
        final var transactionId = entry.getTransactionId();
        CredentialResponseAssert.assertThat(deferredResponse)
                .hasCode(202)
                .hasInterval()
                .hasTransactionId(transactionId);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);
        final var originalOffer = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());
        assertThat(originalOffer.getCredentialValidFrom())
                .isEqualTo(INITIAL_VALID_FROM);
        assertThat(originalOffer.getCredentialValidUntil())
                .isEqualTo(INITIAL_VALID_UNTIL);

        final Map<String, Object> update = new HashMap<>(invalidDates);
        update.put("deferred_offer_ready", ready);

        // When
        final var error = assertThrows(HttpClientErrorException.class,
                () -> issuerManager.updateCredentialForDeferredFlowV2(offer.getManagementId(), update),
                scenario);

        // Then
        ApiErrorAssert.assertThat(error)
                .hasStatus(400);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);
        final var unchangedOffer = issuerManager.getCredentialOfferById(offer.getManagementId(), offer.getOfferId());
        assertThat(unchangedOffer.getCredentialValidFrom())
                .isEqualTo(originalOffer.getCredentialValidFrom());
        assertThat(unchangedOffer.getCredentialValidUntil())
                .isEqualTo(originalOffer.getCredentialValidUntil());

        TimeUnit.SECONDS.sleep(deferredResponse.getBody().get("interval").getAsLong());
        CredentialResponseAssert.assertThat(wallet.getCredentialFromTransactionId(entry))
                .hasCode(202)
                .hasTransactionId(transactionId);
        assertThat(entry.getIssuedCredentials())
                .isEmpty();
    }
}
