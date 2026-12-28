package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationErrorResponseCode;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.ECCryptoSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class VerifierDisclosureLimitsE2ETest extends BaseTest {

    private static final String REQUESTED_CLAIM = "name";

    @ParameterizedTest(name = "[{index}] reject {0}")
    @EnumSource(DisclosureResourceExhaustion.class)
    @XrayTest(
            key = "EIDOMNI-1812",
            summary = "Verifier rejects a disclosure that exceeds the configured resource limits",
            description = """
                    Given an accepted Credential Issuer that signs a holder-bound SD-JWT with a disclosure value nested thousands of levels deep, just above the nesting limit, or with more than one thousand disclosures.
                    When the Wallet presents that credential with a valid Key Binding JWT.
                    Then the Verifier returns HTTP 400 with malformed_credential, persists FAILED without exposing credential claims, emits one callback, and does not fail with an unhandled server error.
                    Deviation: the Credential Issuer attaches disclosures that exceed the Verifier's nesting or disclosure-count resource limit.
                    Spec: RFC 9901 §4.2 and §7.1; EIDOMNI-1594 resource-exhaustion countermeasure.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    @Tag(ReportingTags.UCV_O2E_TRIGGER_WEBHOOK_CALLBACK)
    void presentation_whenDisclosureExceedsResourceLimits_thenRejectedAsMalformedCredential(
            final DisclosureResourceExhaustion exhaustion
    ) throws Exception {
        // Given: a real holder-bound credential is re-signed by an accepted malicious issuer,
        // adding the pathological disclosure and its digest to the signed _sd array.
        final WalletBatchEntry batchEntry = issueBoundCredential();
        final AttackerIssuer attacker = createAcceptedAttackerIssuer();
        final List<String> disclosures = new ArrayList<>();
        if (exhaustion == DisclosureResourceExhaustion.DISCLOSURE_COUNT_OVER_LIMIT) {
            for (int index = 0; index < 1001; index++) {
                disclosures.add(disclosureJson("extra_" + index, "\"value_" + index + "\"", "salt_" + index));
            }
        } else {
            disclosures.add(disclosureJson(
                    "pathological_nested",
                    nestedArray(exhaustion.nestingDepth()),
                    "salt_nested"
            ));
        }
        final String maliciousCredential = credentialWithAdditionalDisclosures(
                batchEntry.getVerifiableCredential(0),
                attacker,
                disclosures
        );
        batchEntry.replaceIssuedCredential(0, maliciousCredential);

        final ManagementResponse verification = createVerification(attacker);
        final RequestObject requestObject = wallet.getVerificationRequestObject(
                verification.getVerificationDeeplink()
        );
        final String presentation = batchEntry.createPresentationForSdJwtIndex(0, requestObject);
        final int callbacksBefore = awaitStableVerifierCallbacks();

        // When
        final HttpClientErrorException exception = assertThrows(
                HttpClientErrorException.class,
                () -> wallet.respondToVerification(requestObject, presentation)
        );

        // Then
        ApiErrorAssert.assertThat(exception)
                .hasStatus(400)
                .hasError("invalid_transaction_data")
                .hasDetail(VerificationErrorResponseCode.MALFORMED_CREDENTIAL.getValue())
                .hasErrorCode(VerificationErrorResponseCode.MALFORMED_CREDENTIAL.getValue());
        final ManagementResponse failedVerification = verifierManager.verifyState(
                verification.getId(),
                VerificationStatus.FAILED
        );
        assertThat(failedVerification.getWalletResponse().getErrorCode())
                .isEqualTo(VerificationErrorResponseCode.MALFORMED_CREDENTIAL);
        assertThat(failedVerification.getWalletResponse().getCredentialSubjectData())
                .as("A rejected pathological presentation must not expose credential claims")
                .isNullOrEmpty();
        awaitOneVerifierCallback(callbacksBefore);
        assertThat(awaitStableVerifierCallbacks())
                .isEqualTo(callbacksBefore + 1);
    }

    @ParameterizedTest(name = "[{index}] nesting depth within limit: {0}")
    @ValueSource(ints = {1, 16, 31})
    @XrayTest(
            key = "EIDOMNI-1813",
            summary = "Verifier still accepts a valid credential whose disclosure nesting is within the limit",
            description = """
                    Given an accepted Credential Issuer that signs a holder-bound SD-JWT with a nested disclosure value within the configured nesting limit.
                    When the Wallet presents that credential with a valid Key Binding JWT.
                    Then the Verifier accepts the presentation and reaches SUCCESS with the requested claim.
                    Spec: RFC 9901 §4.2 and §7.1; EIDOMNI-1594 resource-exhaustion countermeasure.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void presentation_whenDisclosureNestingStaysWithinLimit_thenVerificationSucceeds(
            final int nestingDepth
    ) throws Exception {
        // Given
        final WalletBatchEntry batchEntry = issueBoundCredential();
        final AttackerIssuer attacker = createAcceptedAttackerIssuer();
        final String maliciousCredential = credentialWithAdditionalDisclosures(
                batchEntry.getVerifiableCredential(0),
                attacker,
                List.of(disclosureJson("nested_within_limit", nestedArray(nestingDepth), "salt_within"))
        );
        batchEntry.replaceIssuedCredential(0, maliciousCredential);
        final ManagementResponse verification = createVerification(attacker);
        final RequestObject requestObject = wallet.getVerificationRequestObject(
                verification.getVerificationDeeplink()
        );
        final String presentation = batchEntry.createPresentationForSdJwtIndex(0, requestObject);

        // When
        wallet.respondToVerification(requestObject, presentation);

        // Then
        final ManagementResponse succeeded = verifierManager.verifyState(
                verification.getId(),
                VerificationStatus.SUCCESS
        );
        assertThat(succeeded.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(
                        VerificationRequests.DEFAULT_CREDENTIAL_ID,
                        Map.of(REQUESTED_CLAIM, List.of(CredentialSubjectFixtures.TEXT_MANDATORY_DEFAULT_VALUE))
                ));
    }

    private WalletBatchEntry issueBoundCredential() {
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile()
        );
        return wallet.collectOffer(toUri(offer.getOfferDeeplink()));
    }

    private ManagementResponse createVerification(final AttackerIssuer attacker) {
        return verifierManager.verificationRequest()
                .acceptedIssuerDid(attacker.config().getIssuerDid())
                .withDCQL(List.of(VerificationRequests.dcqlClaim(REQUESTED_CLAIM)))
                .createManagementResponse();
    }

    private AttackerIssuer createAcceptedAttackerIssuer() {
        final URI registryEntry = URI.create(
                "https://%s/api/v1/did/%s".formatted(MockServices.MOCKSERVER_HOST, UUID.randomUUID())
        );
        final IssuerConfig attackerConfig = IssuerConfig.createIssuerConfig(registryEntry, false, null);
        mockServices.replaceDidLog(attackerConfig.getIssuerDid(), attackerConfig.getIssuerDidLog());
        return new AttackerIssuer(attackerConfig);
    }

    /**
     * Re-signs a valid holder-bound credential with the attacker issuer key and adds the given
     * Disclosures to both the signed {@code _sd} digest list and the serialized presentation.
     */
    private String credentialWithAdditionalDisclosures(final String originalCredential,
                                                       final AttackerIssuer attacker,
                                                       final List<String> additionalDisclosures)
            throws ParseException, JOSEException, NoSuchAlgorithmException {
        final SdJwtCredential original = SdJwtCredential.parse(originalCredential);
        final SignedJWT issuerJwt = SignedJWT.parse(original.issuerSignedJwt());
        final JWTClaimsSet originalClaims = issuerJwt.getJWTClaimsSet();
        final List<String> digests = new ArrayList<>();
        final List<String> existingDigests = originalClaims.getStringListClaim("_sd");
        if (existingDigests != null) {
            digests.addAll(existingDigests);
        }
        final List<String> allDisclosures = new ArrayList<>(original.disclosures());
        for (final String disclosure : additionalDisclosures) {
            digests.add(sha256Base64Url(disclosure));
            allDisclosures.add(disclosure);
        }
        final JWTClaimsSet claims = new JWTClaimsSet.Builder(originalClaims)
                .issuer(attacker.config().getIssuerDid())
                .claim("_sd", digests)
                .claim("status", null)
                .build();
        final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(issuerJwt.getHeader().getType())
                .keyID(attacker.config().getIssuerAssertKeyId())
                .customParams(issuerJwt.getHeader().getCustomParams())
                .build();
        final SignedJWT reSigned = new SignedJWT(header, claims);
        reSigned.sign(ECCryptoSupport.createECDSASigner(attacker.config().getKeyPair().getPrivate()));
        assertThat(reSigned.verify(new ECDSAVerifier((ECPublicKey) attacker.config().getKeyPair().getPublic())))
                .as("The malicious issuer credential keeps a cryptographically valid signature")
                .isTrue();
        return reSigned.serialize() + "~" + String.join("~", allDisclosures) + "~";
    }

    private String disclosureJson(final String claimName, final String valueJson, final String salt) {
        final String json = "[\"" + salt + "\",\"" + claimName + "\"," + valueJson + "]";
        return Base64URL.encode(json.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private String nestedArray(final int depth) {
        return "[".repeat(depth) + "true" + "]".repeat(depth);
    }

    private String sha256Base64Url(final String encodedDisclosure) throws NoSuchAlgorithmException {
        final byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(encodedDisclosure.getBytes(StandardCharsets.US_ASCII));
        return Base64URL.encode(digest).toString();
    }

    private record AttackerIssuer(IssuerConfig config) {
    }

    private enum DisclosureResourceExhaustion {
        NESTED_VALUE_33(33),
        NESTED_VALUE_5000(5000),
        DISCLOSURE_COUNT_OVER_LIMIT(0);

        private final int nestingDepth;

        DisclosureResourceExhaustion(final int nestingDepth) {
            this.nestingDepth = nestingDepth;
        }

        int nestingDepth() {
            return nestingDepth;
        }
    }
}
