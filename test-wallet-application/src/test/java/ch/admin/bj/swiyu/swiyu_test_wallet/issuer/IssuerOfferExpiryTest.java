package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;

import java.sql.SQLException;
import java.time.Instant;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class IssuerOfferExpiryTest extends BaseTest {

    @Test
    @XrayTest(
            key = "EIDOMNI-1465",
            summary = "Issuer rejects the Pre-Authorized Code of an expired credential offer",
            description = """
                    Given a non-deferred credential offer whose offer deadline has passed before the wallet redeems it.
                    When the wallet sends the Token Request with the Pre-Authorized Code of that offer.
                    Then the Issuer rejects the request with HTTP 400 invalid_grant, the offer is EXPIRED and no
                    credential is issued.
                    Spec: OID4VCI 1.0 §4.1.1 and §6.3; RFC 6749 §5.2 (invalid_grant: expired authorization grant).
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void tokenRequest_whenOfferExpiredBeforeRedemption_thenInvalidGrantAndNoIssuance() throws SQLException {
        // Given
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT
        );
        final WalletBatchEntry batchEntry = new WalletBatchEntry(wallet);
        batchEntry.receiveDeepLinkAndValidateIt(toUri(offer.getOfferDeeplink()));
        batchEntry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(batchEntry));
        batchEntry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(batchEntry));
        batchEntry.setCredentialConfigurationSupported();
        expireOffer(offer);

        // When
        final HttpClientErrorException exception = assertThrows(
                HttpClientErrorException.class,
                () -> wallet.collectToken(batchEntry)
        );

        // Then
        ApiErrorAssert.assertThat(exception)
                .hasStatus(400)
                .hasError("invalid_grant");
        assertThat(issuerManager.getStatusById(offer.getManagementId()).getStatus())
                .isEqualTo(CredentialStatusType.EXPIRED);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1466",
            summary = "Issuer denies the Credential Request of an offer that expired after the Token Request",
            description = """
                    Given a non-deferred credential offer for which the wallet already holds a valid access token.
                    When the offer deadline passes and the wallet then sends the Credential Request.
                    Then the Issuer denies the request with HTTP 400 credential_request_denied, the offer is EXPIRED
                    and no credential is issued.
                    Spec: OID4VCI 1.0 §8.3.1.2 (credential_request_denied).
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void credentialRequest_whenOfferExpiredAfterTokenRequest_thenDeniedAndNoIssuance() throws SQLException {
        // Given
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT
        );
        final WalletBatchEntry batchEntry = wallet.prepareOffer(toUri(offer.getOfferDeeplink()));
        expireOffer(offer);

        // When
        final HttpClientErrorException exception = assertThrows(
                HttpClientErrorException.class,
                () -> wallet.postCredentialRequest(batchEntry)
        );

        // Then
        ApiErrorAssert.assertThat(exception)
                .hasStatus(400)
                .hasError("credential_request_denied");
        assertThat(batchEntry.getIssuedCredentials())
                .isEmpty();
        assertThat(issuerManager.getStatusById(offer.getManagementId()).getStatus())
                .isEqualTo(CredentialStatusType.EXPIRED);
    }

    @Test
    @DisplayName("EIDOMNI-1612 Credential Issuer rejects expired deferred offers before any management status check")
    @XrayTest(
            key = "EIDOMNI-1612",
            summary = "Credential Issuer rejects expired deferred offers before any management status check",
            description = """
                    Given a DEFERRED Credential Offer whose deadline has passed while the Wallet's access token remains valid.
                    When the Wallet sends a Deferred Credential Request before any Management API status lookup.
                    Then the Credential Issuer returns HTTP 400 credential_request_denied, persists EXPIRED, and issues no Credential.
                    Spec: OID4VCI 1.0 §9.3 and Swiss issuance profile §9. Offer expiration: EIDOMNI-1612.
                    """
    )
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    void deferredCredentialRequest_whenOfferExpiredAndTokenValid_thenDeniedAndOfferExpired() throws SQLException {
        // Given a pending transaction with only the offer deadline moved into the past.
        wallet.setProfile(WalletProfile.swiss());
        final var offer = issuerManager.createDeferredCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final var batchEntry = wallet.collectTransactionIdFromDeferredOffer(toUri(offer.getOfferDeeplink()));
        CredentialResponseAssert.assertThat(batchEntry.getCredentialResponse())
                .hasCode(202);
        expireOffer(offer);

        // Read persisted state directly because the Management API status lookup can expire the offer itself.
        final String schema = currentIssuer.imageConfig().getDbSchema();
        try (var statement = connection.prepareStatement("""
                SELECT offer.credential_status, management.access_token_expiration_timestamp
                FROM %s.credential_offer offer
                JOIN %s.credential_management management ON management.id = offer.credential_management_id
                WHERE offer.id = ? AND management.id = ?
                """.formatted(schema, schema))) {
            statement.setObject(1, offer.getOfferId());
            statement.setObject(2, offer.getManagementId());
            try (var state = statement.executeQuery()) {
                assertThat(state.next())
                        .isTrue();
                assertThat(state.getString("credential_status"))
                        .isEqualTo(CredentialStatusType.DEFERRED.name());
                assertThat(state.getLong("access_token_expiration_timestamp"))
                        .isGreaterThan(Instant.now().getEpochSecond());
            }

            // When the Wallet polls the Deferred Credential Endpoint.
            final var rejection = assertThrows(HttpClientErrorException.class,
                    () -> wallet.getCredentialFromTransactionId(batchEntry),
                    () -> "Expected the expired offer to be rejected, but the issuer returned HTTP "
                            + batchEntry.getCredentialResponse().getStatus());

            // Then the poll itself rejects the request and persists the expiration.
            ApiErrorAssert.assertThat(rejection)
                    .hasStatus(400)
                    .hasError("credential_request_denied");
            assertThat(batchEntry.getIssuedCredentials())
                    .isEmpty();
            try (var state = statement.executeQuery()) {
                assertThat(state.next())
                        .isTrue();
                assertThat(state.getString("credential_status"))
                        .isEqualTo(CredentialStatusType.EXPIRED.name());
            }
        }
    }

    /** Moves only this offer's deadline into the past; no scheduler or concurrent request is involved. */
    private void expireOffer(final CredentialWithDeeplinkResponse offer) throws SQLException {
        final String schema = currentIssuer.imageConfig().getDbSchema();
        try (var statement = connection.prepareStatement("UPDATE " + schema
                + ".credential_offer SET offer_expiration_timestamp = ? WHERE id = ? AND credential_management_id = ?")) {
            statement.setLong(1, Instant.now().minusSeconds(1).getEpochSecond());
            statement.setObject(2, offer.getOfferId());
            statement.setObject(3, offer.getManagementId());
            assertThat(statement.executeUpdate())
                    .isEqualTo(1);
        }
    }
}
