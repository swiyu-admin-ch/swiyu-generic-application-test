package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.gen.issuer.model.OAuthToken;
import ch.admin.bj.swiyu.gen.issuer.model.TransactionCodeConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.DEFAULT)
@UseWallet(dpop = true)
class TransactionCodeTest extends BaseTest {

    private static final String ZERO_TRANSACTION_CODE = "000000";

    @ParameterizedTest(name = "[{index}] length present={0}, description present={1}")
    @CsvSource({"false, false", "false, true", "true, false", "true, true"})
    @XrayTest(
            key = "EIDOMNI-1346",
            summary = "Redeem a pre-authorized credential offer with a valid transaction code",
            description = """
                    Verifies that a transaction code explicitly enabled for the offer is returned to the Business
                    Issuer as a six-digit numeric value, advertised in the credential offer, and accepted together
                    with a DPoP-protected pre-authorized code token request.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void preAuthorizedOffer_whenTransactionCodeIsValid_thenCredentialIsIssued(
            final boolean includeLength, final boolean includeDescription) {
        // Given
        final String description = "Enter the code sent by the Business Issuer through a separate channel";
        final Map<String, Object> transactionCodeConfig = new LinkedHashMap<>();
        transactionCodeConfig.put("use_tx_code", true);
        if (includeLength) {
            transactionCodeConfig.put("length", 6);
        }
        if (includeDescription) {
            transactionCodeConfig.put("description", description);
        }
        // Send JSON directly: the generated TransactionCodeConfig would supply length=6 before the HTTP request.
        final String requestBody = JsonConverter.toJsonString(Map.of(
                "metadata_credential_supported_id", List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT),
                "credential_subject_data", CredentialOffer.defaultSubjectData(),
                "credential_metadata", Map.of("deferred", false),
                "status_lists", List.of(getCurrentStatusList().getStatusRegistryUrl()),
                "offer_validity_seconds", 86400,
                "tx_code_config", transactionCodeConfig));

        // When the Business Issuer creates the offer and the Wallet redeems it
        final var response = issuerManager.getCredentialApi().getApiClient().getRestClient()
                .post()
                .uri(issuerConfig.getIssuerServiceUrl() + "/management/api/credentials")
                .contentType(MediaType.APPLICATION_JSON)
                .body(requestBody)
                .retrieve()
                .toEntity(CredentialWithDeeplinkResponse.class);
        assertThat(response.getStatusCode().value())
                .isEqualTo(200);
        final CredentialWithDeeplinkResponse credentialOffer = response.getBody();
        assertThat(credentialOffer)
                .isNotNull();

        assertThat(credentialOffer.getTxCode())
                .as("transaction code returned to the Business Issuer")
                .matches("^[0-9]{6}$");

        final WalletBatchEntry walletEntry = wallet.createWalletBatchEntry();
        walletEntry.setTransactionCode(credentialOffer.getTxCode());
        wallet.collectOffer(walletEntry, toUri(credentialOffer.getOfferDeeplink()));

        // Then
        final var transactionCodeMetadata = walletEntry.getCredentialOffer().getTransactionCodeMetadata();
        assertThat(transactionCodeMetadata)
                .as("transaction-code metadata in the credential offer")
                .isNotNull();
        final String effectiveInputMode = transactionCodeMetadata.has("input_mode")
                ? transactionCodeMetadata.get("input_mode").getAsString()
                : "numeric";
        assertThat(effectiveInputMode)
                .as("effective OID4VCI input mode, using the numeric default when omitted")
                .isEqualTo("numeric");
        assertThat(transactionCodeMetadata.get("length").getAsInt())
                .as("six-digit length configured explicitly or defaulted by the Issuer Management API contract")
                .isEqualTo(6);
        if (includeDescription) {
            assertThat(transactionCodeMetadata.get("description").getAsString())
                    .isEqualTo(description);
        } else {
            assertThat(transactionCodeMetadata.has("description"))
                    .isFalse();
        }
        assertThat(transactionCodeMetadata.entrySet())
                .as("public transaction-code metadata must not expose the out-of-band code")
                .noneMatch(entry -> entry.getValue().isJsonPrimitive()
                        && credentialOffer.getTxCode().equals(entry.getValue().getAsString()));
        assertThat(walletEntry.getToken().getTokenType())
                .isEqualTo("DPoP");
        SdJwtBatchAssert.assertThat(walletEntry.getIssuedCredentials())
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique();
        issuerManager.verifyStatus(credentialOffer.getManagementId(), CredentialStatusType.ISSUED);
    }

    @ParameterizedTest(name = "[{index}] length={0}")
    @ValueSource(ints = {4, 8})
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Credential Issuer generates and redeems a numeric transaction code with the configured length",
            description = """
                    Given the Business Issuer creates a credential offer requiring a numeric transaction code with a configured length.
                    When the Wallet redeems the offer with the generated transaction code using DPoP.
                    Then the Issuer returns a numeric transaction code of that length, advertises the same length in the credential offer, and issues the requested Credential.
                    Spec: OID4VCI 1.0 §4.1.1, §6.1; Swiss issuance profile §3.5.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void preAuthorizedOffer_whenTransactionCodeLengthIsConfigured_thenCredentialIsIssued(final int length) {
        // Given
        final String description = "Enter the code sent by the Business Issuer through a separate channel";
        final CredentialWithDeeplinkResponse credentialOffer =
                issuerManager.createCredentialOfferWithTransactionCode(
                        CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                        new TransactionCodeConfig()
                                .useTxCode(true)
                                .length(length)
                                .inputMode(TransactionCodeConfig.InputModeEnum.NUMERIC)
                                .description(description));

        assertThat(credentialOffer.getTxCode())
                .as("numeric transaction code returned to the Business Issuer")
                .matches("^[0-9]{%d}$".formatted(length));

        // When the Wallet redeems the offer with the generated transaction code
        final WalletBatchEntry walletEntry = wallet.createWalletBatchEntry();
        walletEntry.setTransactionCode(credentialOffer.getTxCode());
        wallet.collectOffer(walletEntry, toUri(credentialOffer.getOfferDeeplink()));

        // Then
        final var transactionCodeMetadata = walletEntry.getCredentialOffer().getTransactionCodeMetadata();
        assertThat(transactionCodeMetadata)
                .as("transaction-code metadata in the credential offer")
                .isNotNull();
        assertThat(transactionCodeMetadata.get("input_mode").getAsString())
                .as("configured input mode in the credential offer")
                .isEqualTo("numeric");
        assertThat(transactionCodeMetadata.get("length").getAsInt())
                .as("configured transaction-code length in the credential offer")
                .isEqualTo(length);
        assertThat(transactionCodeMetadata.get("description").getAsString())
                .as("configured transaction-code description in the credential offer")
                .isEqualTo(description);
        assertThat(walletEntry.getToken().getTokenType())
                .isEqualTo("DPoP");
        SdJwtBatchAssert.assertThat(walletEntry.getIssuedCredentials())
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique();
        issuerManager.verifyStatus(credentialOffer.getManagementId(), CredentialStatusType.ISSUED);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Credential Issuer issues an alphanumeric transaction code when text input mode is configured",
            description = """
                    Given the Business Issuer creates a credential offer with a transaction code configured for text input mode and a custom length.
                    When the Wallet redeems the offer with the returned alphanumeric transaction code using DPoP.
                    Then the Issuer advertises text input mode and the configured length in the credential offer, accepts the code, and issues the requested Credential.
                    Spec: OID4VCI 1.0 §4.1.1, §6.1; Swiss issuance profile §3.5.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void preAuthorizedOffer_whenTransactionCodeInputModeIsText_thenAlphanumericCodeIsIssued() {
        // Given
        final int length = 8;
        final String description = "Enter the alphanumeric code sent by e-mail";
        final CredentialWithDeeplinkResponse credentialOffer =
                issuerManager.createCredentialOfferWithTransactionCode(
                        CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                        new TransactionCodeConfig()
                                .useTxCode(true)
                                .length(length)
                                .inputMode(TransactionCodeConfig.InputModeEnum.TEXT)
                                .description(description));

        assertThat(credentialOffer.getTxCode())
                .as("text transaction code returned to the Business Issuer")
                .matches("^[A-Za-z0-9]{%d}$".formatted(length));
        assertThat(credentialOffer.getTxCode())
                .as("text transaction code is not restricted to digits")
                .containsPattern("[A-Za-z]");

        // When the Wallet redeems the offer with the alphanumeric transaction code
        final WalletBatchEntry walletEntry = wallet.createWalletBatchEntry();
        walletEntry.setTransactionCode(credentialOffer.getTxCode());
        wallet.collectOffer(walletEntry, toUri(credentialOffer.getOfferDeeplink()));

        // Then
        final var transactionCodeMetadata = walletEntry.getCredentialOffer().getTransactionCodeMetadata();
        assertThat(transactionCodeMetadata)
                .as("transaction-code metadata in the credential offer")
                .isNotNull();
        assertThat(transactionCodeMetadata.get("input_mode").getAsString())
                .as("configured input mode in the credential offer")
                .isEqualTo("text");
        assertThat(transactionCodeMetadata.get("length").getAsInt())
                .as("configured transaction-code length in the credential offer")
                .isEqualTo(length);
        assertThat(transactionCodeMetadata.get("description").getAsString())
                .as("configured transaction-code description in the credential offer")
                .isEqualTo(description);
        assertThat(walletEntry.getToken().getTokenType())
                .isEqualTo("DPoP");
        SdJwtBatchAssert.assertThat(walletEntry.getIssuedCredentials())
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique();
        issuerManager.verifyStatus(credentialOffer.getManagementId(), CredentialStatusType.ISSUED);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Credential Issuer accepts the correct text transaction code after a mistyped attempt",
            description = """
                    Given the Business Issuer creates a credential offer whose transaction code uses text input mode.
                    When the Wallet sends a wrong transaction code and then retries with the correct text transaction code.
                    Then the Issuer answers invalid_tx_code to the first attempt, keeps the offer redeemable, and issues the Credential on retry.
                    Spec: OID4VCI 1.0 §6.1, §6.3; Swiss issuance profile §3.5, §6.3.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void preAuthorizedOffer_whenTextTransactionCodeIsMistyped_thenRetryWithCorrectCodeIssuesCredential() {
        // Given
        final CredentialWithDeeplinkResponse credentialOffer =
                issuerManager.createCredentialOfferWithTransactionCode(
                        CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                        new TransactionCodeConfig()
                                .useTxCode(true)
                                .length(8)
                                .inputMode(TransactionCodeConfig.InputModeEnum.TEXT));
        assertThat(credentialOffer.getTxCode())
                .as("text transaction code returned to the Business Issuer")
                .matches("^[A-Za-z0-9]{8}$");
        final String wrongTextTransactionCode = "!!!!!!!!";

        // When the holder sends a wrong transaction code
        final WalletBatchEntry mistypedWalletEntry = wallet.createWalletBatchEntry();
        mistypedWalletEntry.setTransactionCode(wrongTextTransactionCode);
        final HttpClientErrorException mistypedException = assertThrows(
                HttpClientErrorException.class,
                () -> wallet.collectOffer(mistypedWalletEntry, toUri(credentialOffer.getOfferDeeplink())));

        // Then the offer remains redeemable and the correct text code issues the Credential
        ApiErrorAssert.assertThat(mistypedException)
                .hasStatus(400)
                .hasError("invalid_tx_code");
        assertThat(issuerManager.getCredentialOfferStatusById(
                credentialOffer.getManagementId(), credentialOffer.getOfferId()).getStatus())
                .isEqualTo(CredentialStatusType.OFFERED);
        final WalletBatchEntry validWalletEntry = wallet.createWalletBatchEntry();
        validWalletEntry.setTransactionCode(credentialOffer.getTxCode());
        wallet.collectOffer(validWalletEntry, toUri(credentialOffer.getOfferDeeplink()));
        assertThat(validWalletEntry.getToken().getTokenType())
                .isEqualTo("DPoP");
        SdJwtBatchAssert.assertThat(validWalletEntry.getIssuedCredentials())
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique();
        issuerManager.verifyStatus(credentialOffer.getManagementId(), CredentialStatusType.ISSUED);
    }

    @ParameterizedTest(name = "[{index}] input_mode={0}")
    @ValueSource(strings = {"alphanumeric", "TEXT"})
    @XrayTest(
            key = "EIDOMNI-XXX",
            summary = "Business Issuer rejects an unsupported transaction-code input mode",
            description = """
                    Given a credential offer creation request with an unsupported transaction-code input mode.
                    When the Business Issuer sends the request to the Issuer Management API.
                    Then the Credential Issuer rejects the request as unprocessable without returning a credential offer.
                    Spec: OID4VCI 1.0 §4.1.1.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    void credentialOffer_whenTransactionCodeInputModeIsUnsupported_thenOfferIsRejected(
            final String unsupportedInputMode) {
        // Given
        final Map<String, Object> transactionCodeConfig = new LinkedHashMap<>();
        transactionCodeConfig.put("use_tx_code", true);
        transactionCodeConfig.put("length", 6);
        transactionCodeConfig.put("input_mode", unsupportedInputMode);
        final String requestBody = JsonConverter.toJsonString(Map.of(
                "metadata_credential_supported_id", List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT),
                "credential_subject_data", CredentialOffer.defaultSubjectData(),
                "credential_metadata", Map.of("deferred", false),
                "status_lists", List.of(getCurrentStatusList().getStatusRegistryUrl()),
                "offer_validity_seconds", 86400,
                "tx_code_config", transactionCodeConfig));

        // When the Business Issuer creates the offer with the unsupported input mode
        final HttpClientErrorException exception = assertThrows(
                HttpClientErrorException.class,
                () -> issuerManager.getCredentialApi().getApiClient().getRestClient()
                        .post()
                        .uri(issuerConfig.getIssuerServiceUrl() + "/management/api/credentials")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(requestBody)
                        .retrieve()
                        .toEntity(CredentialWithDeeplinkResponse.class));

        // Then
        ApiErrorAssert.assertThat(exception)
                .hasStatus(422)
                .hasErrorDescription("Unprocessable Content")
                .containsDetail("transactionCodeConfig.inputMode");
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1359",
            summary = "Reject invalid transaction codes and permanently lock the offer after five failed attempts",
            description = """
                    Verifies retry after a mistyped transaction code, rejection of missing and malformed values,
                    invalid_tx_code responses for all five allowed attempts, invalid_grant on any subsequent request,
                    and terminal offer lockout even if the correct code is subsequently supplied.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void preAuthorizedOffer_whenTransactionCodeAttemptsFail_thenRetryAndLockoutAreEnforced() {
        // Given a retryable offer
        final CredentialWithDeeplinkResponse retryableOffer = issuerManager.createCredentialOfferWithTransactionCode(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        assertThat(retryableOffer.getTxCode())
                .as("transaction code returned to the Business Issuer")
                .matches("^[0-9]{6}$");
        final String firstWrongCode = ZERO_TRANSACTION_CODE.equals(retryableOffer.getTxCode())
                ? "999999"
                : ZERO_TRANSACTION_CODE;
        final WalletBatchEntry retryableWalletEntry = wallet.createWalletBatchEntry();

        // When the holder mistypes the code once
        retryableWalletEntry.setTransactionCode(firstWrongCode);
        final HttpClientErrorException retryableException = assertThrows(
                HttpClientErrorException.class,
                () -> wallet.collectOffer(retryableWalletEntry, toUri(retryableOffer.getOfferDeeplink())));

        // Then another attempt remains possible
        // The Swiss product profile uses invalid_tx_code to distinguish retryable failures from terminal lockout.
        ApiErrorAssert.assertThat(retryableException)
                .hasStatus(400)
                .hasError("invalid_tx_code");
        assertThat(retryableException.getResponseHeaders())
                .isNotNull();
        assertThat(retryableException.getResponseHeaders().getContentType())
                .isNotNull()
                .satisfies(contentType ->
                        assertThat(MediaType.APPLICATION_JSON.isCompatibleWith(contentType))
                                .isTrue());
        final WalletBatchEntry successfulRetryWalletEntry = wallet.createWalletBatchEntry();
        successfulRetryWalletEntry.setTransactionCode(retryableOffer.getTxCode());
        wallet.collectOffer(successfulRetryWalletEntry, toUri(retryableOffer.getOfferDeeplink()));
        assertThat(successfulRetryWalletEntry.getToken().getAccessToken())
                .isNotBlank();
        assertThat(successfulRetryWalletEntry.getToken().getTokenType())
                .isEqualTo("DPoP");
        issuerManager.verifyStatus(retryableOffer.getManagementId(), CredentialStatusType.ISSUED);

        // Given a second offer that will reach the retry limit
        final CredentialWithDeeplinkResponse lockedOffer = issuerManager.createCredentialOfferWithTransactionCode(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        assertThat(lockedOffer.getTxCode())
                .as("transaction code returned to the Business Issuer")
                .matches("^[0-9]{6}$");
        final String lockedOfferWrongCode = ZERO_TRANSACTION_CODE.equals(lockedOffer.getTxCode())
                ? "999999"
                : ZERO_TRANSACTION_CODE;
        final String[] invalidTransactionCodes = {
                null,
                "ABCDEF",
                "12345",
                lockedOfferWrongCode,
                lockedOfferWrongCode
        };

        // When all five allowed attempts are invalid
        for (String invalidTransactionCode : invalidTransactionCodes) {
            final WalletBatchEntry invalidCodeWalletEntry = wallet.createWalletBatchEntry();
            invalidCodeWalletEntry.setTransactionCode(invalidTransactionCode);
            final HttpClientErrorException invalidCodeException = assertThrows(
                    HttpClientErrorException.class,
                    () -> wallet.collectOffer(invalidCodeWalletEntry, toUri(lockedOffer.getOfferDeeplink())));

            // Then the attempted transaction code is rejected without exposing the expected value
            ApiErrorAssert.assertThat(invalidCodeException)
                    .hasStatus(400)
                    .hasError("invalid_tx_code");
            assertThat(invalidCodeException.getResponseHeaders())
                    .isNotNull();
            assertThat(invalidCodeException.getResponseHeaders().getContentType())
                    .isNotNull()
                    .satisfies(contentType ->
                            assertThat(MediaType.APPLICATION_JSON.isCompatibleWith(contentType))
                                    .isTrue());
        }

        // When the correct code is submitted as the sixth attempt
        final WalletBatchEntry lockedOfferWalletEntry = wallet.createWalletBatchEntry();
        lockedOfferWalletEntry.setTransactionCode(lockedOffer.getTxCode());
        final HttpClientErrorException lockedOfferException = assertThrows(
                HttpClientErrorException.class,
                () -> wallet.collectOffer(lockedOfferWalletEntry, toUri(lockedOffer.getOfferDeeplink())));

        // Then the offer is permanently invalidated regardless of the now-correct code
        ApiErrorAssert.assertThat(lockedOfferException)
                .hasStatus(400)
                .hasError("invalid_grant");
        assertThat(lockedOfferException.getResponseHeaders())
                .isNotNull();
        assertThat(lockedOfferException.getResponseHeaders().getContentType())
                .isNotNull()
                .satisfies(contentType ->
                        assertThat(MediaType.APPLICATION_JSON.isCompatibleWith(contentType))
                                .isTrue());
        assertThat(issuerManager.getCredentialOfferStatusById(
                lockedOffer.getManagementId(), lockedOffer.getOfferId()).getStatus())
                .as("offer is in a terminal invalidated state")
                .isIn(CredentialStatusType.CANCELLED, CredentialStatusType.EXPIRED);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1410",
            summary = "Consume a transaction-code-protected pre-authorized code only once under concurrent requests",
            description = """
                    Verifies that two concurrent DPoP-protected token requests using the same pre-authorized_code and
                    valid tx_code cannot both succeed. Exactly one access token is returned, the competing request is
                    rejected with invalid_grant, and the successful token remains usable for credential issuance.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I2_GET_AUTHORIZATION_FOR_ISSUING)
    void preAuthorizedOffer_whenValidTokenRequestsRace_thenCodeIsConsumedOnlyOnce() throws Exception {
        // Given
        final CredentialWithDeeplinkResponse credentialOffer = issuerManager.createCredentialOfferWithTransactionCode(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        assertThat(credentialOffer.getTxCode())
                .as("transaction code returned to the Business Issuer")
                .matches("^[0-9]{6}$");

        final WalletBatchEntry firstWalletEntry = wallet.createWalletBatchEntry();
        firstWalletEntry.receiveDeepLinkAndValidateIt(
                wallet.getIssuerContext().getContextualizedUri(toUri(credentialOffer.getOfferDeeplink())));
        firstWalletEntry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(firstWalletEntry));
        firstWalletEntry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(firstWalletEntry));
        firstWalletEntry.setTransactionCode(credentialOffer.getTxCode());

        final WalletBatchEntry secondWalletEntry = wallet.createWalletBatchEntry();
        secondWalletEntry.receiveDeepLinkAndValidateIt(
                wallet.getIssuerContext().getContextualizedUri(toUri(credentialOffer.getOfferDeeplink())));
        secondWalletEntry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(secondWalletEntry));
        secondWalletEntry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(secondWalletEntry));
        secondWalletEntry.setTransactionCode(credentialOffer.getTxCode());

        final String firstDpopNonce = wallet.collectDPoPNonce(firstWalletEntry);
        final String firstDpopProof = wallet.createDpopProof(
                firstWalletEntry.getIssuerTokenUri().toString(),
                firstDpopNonce);
        final String secondDpopNonce = wallet.collectDPoPNonce(secondWalletEntry);
        final String secondDpopProof = wallet.createDpopProof(
                secondWalletEntry.getIssuerTokenUri().toString(),
                secondDpopNonce);

        final CyclicBarrier tokenRequestBarrier = new CyclicBarrier(2);
        final Callable<Object> firstTokenRequest = () -> {
            tokenRequestBarrier.await(10, TimeUnit.SECONDS);
            try {
                return wallet.collectTokenWithDPoP(firstWalletEntry, firstDpopProof);
            } catch (HttpClientErrorException exception) {
                return exception;
            }
        };
        final Callable<Object> secondTokenRequest = () -> {
            tokenRequestBarrier.await(10, TimeUnit.SECONDS);
            try {
                return wallet.collectTokenWithDPoP(secondWalletEntry, secondDpopProof);
            } catch (HttpClientErrorException exception) {
                return exception;
            }
        };

        // When
        final List<Object> tokenRequestResults;
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            final var firstResult = executor.submit(firstTokenRequest);
            final var secondResult = executor.submit(secondTokenRequest);
            tokenRequestResults = List.of(
                    firstResult.get(30, TimeUnit.SECONDS),
                    secondResult.get(30, TimeUnit.SECONDS));
        }

        // Then
        final List<OAuthToken> issuedTokens = tokenRequestResults.stream()
                .filter(OAuthToken.class::isInstance)
                .map(OAuthToken.class::cast)
                .toList();
        final List<HttpClientErrorException> rejectedRequests = tokenRequestResults.stream()
                .filter(HttpClientErrorException.class::isInstance)
                .map(HttpClientErrorException.class::cast)
                .toList();

        assertThat(issuedTokens)
                .as("access tokens returned for one pre-authorized code")
                .hasSize(1);
        assertThat(issuedTokens.getFirst().getAccessToken())
                .isNotBlank();
        assertThat(issuedTokens.getFirst().getTokenType())
                .isEqualTo("DPoP");
        assertThat(rejectedRequests)
                .as("concurrent token requests rejected after the code was consumed")
                .hasSize(1);
        ApiErrorAssert.assertThat(rejectedRequests.getFirst())
                .hasStatus(400)
                .hasError("invalid_grant");

        firstWalletEntry.setToken(issuedTokens.getFirst());
        firstWalletEntry.generateHolderKeys(CredentialConfigurationFixtures.BATCH_SIZE);
        firstWalletEntry.setCNonce(wallet.collectCNonce(firstWalletEntry));
        firstWalletEntry.createProofs();
        final List<String> issuedCredentials = wallet.getVerifiableCredentialFromIssuer(firstWalletEntry);

        SdJwtBatchAssert.assertThat(issuedCredentials)
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique();
        issuerManager.verifyStatus(credentialOffer.getManagementId(), CredentialStatusType.ISSUED);
    }
}
