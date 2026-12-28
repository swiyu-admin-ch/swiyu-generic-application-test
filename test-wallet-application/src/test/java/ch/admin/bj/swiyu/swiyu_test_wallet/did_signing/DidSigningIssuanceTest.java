package ch.admin.bj.swiyu.swiyu_test_wallet.did_signing;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.TestConstants;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.SwiyuDeeplink;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.ContainerUtil.getResourcePath;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class DidSigningIssuanceTest extends BaseTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PROOF_ALGORITHMS = "proof_signing_alg_values_supported";
    private static final String CONFIGURATION = CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT;
    private static final int BATCH_SIZE = CredentialConfigurationFixtures.BATCH_SIZE;

    @Autowired
    private IssuerRuntimeFactory issuers;

    // Tests with the standard signing metadata share one container per algorithm. Each test owns its offers.
    private final RunningContainers<String, IssuerHandle> runningIssuers = new RunningContainers<>(IssuerHandle::container);

    @AfterEach
    void restoreDefaultStatusList() {
        mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
    }

    @AfterAll
    void stopSigningContainers() {
        runningIssuers.stopAll();
    }

    @ParameterizedTest(name = "{0} signed discovery endpoints")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1773",
            summary = "All signed discovery routes identify the expected global or tenant Issuer",
            description = """
                    Given a signed Issuer and a fresh tenant.
                    When the Wallet requests each signed credential and authorization server metadata route.
                    Then each signature, subject, endpoint identity and advertised algorithm matches the configuration.
                    Spec: OID4VCI 1.0 §12.2 and Swiss issuance profile, Issuer Metadata.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_M1_PROVIDE_METADATA_RELATED_TO_VCS)
    void discovery_whenJwtRequested_thenEverySignedRouteUsesTheAssertionKey(final String algorithm) throws Exception {
        assumeFalse(Set.of("ES256", "Ed25519").contains(algorithm),
                "Signed discovery metadata omits Ed25519 from dpop_signing_alg_values_supported.");

        // Given
        final var issuer = runningIssuer(algorithm);
        final var signer = new TrustedWalletSigner(issuer.config().getIssuerAssertKeyId(),
                issuer.config().getKeyPair().getPublic());
        final var offer = issuer.manager().createCredentialOffer(CONFIGURATION,
                CredentialSubjectFixtures.completeEmployeeProfile());
        final var link = new SwiyuDeeplink(offer.getOfferDeeplink());
        final var paths = List.of(
                "/oid4vci/.well-known/openid-credential-issuer",
                "/.well-known/openid-credential-issuer",
                "/.well-known/openid-credential-issuer/oid4vci",
                "/{tid}/.well-known/openid-credential-issuer",
                "/oid4vci/{tid}/.well-known/openid-credential-issuer",
                "/.well-known/openid-credential-issuer/{tid}",
                "/.well-known/openid-credential-issuer/oid4vci/{tid}",
                "/{tid}/.well-known/openid-configuration",
                "/oid4vci/{tid}/.well-known/openid-configuration",
                "/oid4vci/{tid}/.well-known/oauth-authorization-server",
                "/{tid}/.well-known/oauth-authorization-server",
                "/{tid}/.well-known/oauth-authorization-server/oid4vci",
                "/.well-known/oauth-authorization-server/{tid}",
                "/.well-known/oauth-authorization-server/{tid}/oid4vci");

        // When
        assertAll(paths.stream().<Executable>map(path ->
                () -> assertSignedMetadata(issuer, signer, link, path, algorithm)));
    }

    @Test
    @XrayTest(key = "EIDOMNI-1793",
            summary = "Wallet rejects a valid Ed25519 credential when signed metadata advertises only ES256",
            description = """
                    Given an Issuer with an Ed25519 assertion key and the standard ES256-only credential configuration.
                    When the Wallet verifies the signed metadata and receives an Ed25519 SD-JWT VC.
                    Then it rejects the algorithm mismatch before storing any credential.
                    Deviation: The Issuer signs the credential with an algorithm absent from its configuration.
                    Spec: OID4VCI 1.0 §12.2.4 and Appendix A.3.2.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void issuance_whenValidEd25519CredentialIsNotAdvertised_thenWalletRejectsTheBatch() throws Exception {
        // Given
        final var issuer = startConfiguredIssuer("Ed25519", null);
        try (var _ = issuer.container()) {
            trustIssuer(issuer);
            final var offer = issuer.manager().createCredentialOffer(CONFIGURATION,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var entry = wallet.prepareOffer(toUri(offer.getOfferDeeplink()));
            assertThat(entry.getIssuerMetadata().getCredentialConfigurationsSupported().get(CONFIGURATION)
                    .getCredentialSigningAlgValuesSupported())
                    .containsExactly("ES256");

            // When / Then
            assertThatThrownBy(() -> wallet.postCredentialRequest(entry))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("credential_signing_alg_values_supported")
                    .hasMessageContaining("Ed25519")
                    .hasMessageContaining("ES256");
            assertThat(entry.getIssuedCredentials())
                    .isEmpty();
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        }
    }

    @Test
    @XrayTest(key = "EIDOMNI-1794",
            summary = "Wallet rejects a valid ES256 credential when signed metadata advertises only Ed25519",
            description = """
                    Given a Credential Issuer advertising Ed25519 for credentials and ES256 for holder proofs.
                    When the Wallet submits a valid ES256 proof and receives an ES256 SD-JWT VC.
                    Then the Wallet rejects the credential before storage even though its signature verifies.
                    Deviation: The Issuer signs the credential with an algorithm advertised only for holder proofs.
                    Spec: OID4VCI 1.0 §12.2.4 and Appendix A.3.2. Ed25519 is a product extension.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void issuance_whenValidEs256CredentialIsNotAdvertised_thenWalletRejectsTheBatch() throws Exception {
        // Given
        final var issuer = startConfiguredIssuer("ES256", IssuerMetadataFixtures.credentialSigningMetadata("Ed25519"));
        try (var _ = issuer.container()) {
            trustIssuer(issuer);
            final var offer = issuer.manager().createCredentialOffer(CONFIGURATION,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var entry = wallet.prepareOffer(toUri(offer.getOfferDeeplink()));
            final var configuration = entry.getIssuerMetadata().getCredentialConfigurationsSupported().get(CONFIGURATION);
            assertThat(configuration.getCredentialSigningAlgValuesSupported())
                    .containsExactly("Ed25519");
            assertThat(configuration.getProofTypesSupported().get("jwt").getProofSigningAlgValuesSupported())
                    .containsExactly("ES256");

            // When / Then
            assertThatThrownBy(() -> wallet.postCredentialRequest(entry))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("JWS alg ES256")
                    .hasMessageContaining("credential_signing_alg_values_supported")
                    .hasMessageContaining("Ed25519");
            assertThat(entry.getIssuedCredentials())
                    .isEmpty();
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        }
    }

    @ParameterizedTest(name = "[{index}] only {0} advertised for proofs, reject {1} then accept {0}")
    @CsvSource({"Ed25519, ES256", "ES256, Ed25519"})
    @XrayTest(key = "EIDOMNI-1795",
            summary = "Credential Issuer rejects an unadvertised holder proof and accepts a conformant retry",
            description = """
                    Given signed metadata allowing exactly one holder proof algorithm and ES256 credential signing.
                    When a valid proof uses the other algorithm, the Wallet refuses to send it locally.
                    Then the Issuer independently returns invalid_proof and keeps the offer usable for an allowed proof.
                    Deviation: The Wallet submits a signed proof outside proof_signing_alg_values_supported.
                    Spec: OID4VCI 1.0 §§8.3.1, 12.2.4 and Appendix F.1. Ed25519 is a product extension.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void credentialRequest_whenProofAlgorithmIsNotAdvertised_thenRejectedAndAllowedRetrySucceeds(
            String allowed, String excluded, @TempDir Path directory) throws Exception {
        // Given
        final var issuer = startConfiguredIssuer("ES256", singleProofAlgorithm(directory, allowed));
        try (var _ = issuer.container()) {
            trustIssuer(issuer);
            final var offer = issuer.manager().createCredentialOffer(CONFIGURATION,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
            final var configuration = entry.getIssuerMetadata().getCredentialConfigurationsSupported().get(CONFIGURATION);
            assertThat(configuration.getCredentialSigningAlgValuesSupported())
                    .containsExactly("ES256");
            assertThat(configuration.getProofTypesSupported().get("jwt").getProofSigningAlgValuesSupported())
                    .containsExactly(allowed);
            assertThat(entry.getToken().getTokenType())
                    .isEqualTo("DPoP");
            assertThat(wallet.getDpopPublicKey().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.ES256);
            final var before = issuer.manager().getStatusById(offer.getManagementId()).getStatus();
            entry.setCNonce(wallet.collectCNonce(entry));
            useHolderProof(entry, allowed);
            final var request = (ObjectNode) JSON.readTree(wallet.createCredentialRequestPayload(entry));

            // Only the holder proof differs from the allowed request. Keep DPoP and encryption enabled.
            useHolderProof(entry, excluded);
            final var proof = SignedJWT.parse(entry.getProofsAsJwt().getFirst());
            assertThat(proof.getHeader().getAlgorithm().getName())
                    .isEqualTo(excluded);
            assertThat(JdkSignature.verifies(proof, proof.getHeader().getJWK()))
                    .isTrue();
            assertThat(proof.getJWTClaimsSet().getAudience())
                    .containsExactly(entry.getIssuerMetadata().getCredentialIssuer());
            assertThat(proof.getJWTClaimsSet().getStringClaim("nonce"))
                    .isEqualTo(entry.getCNonce());
            assertThatThrownBy(() -> wallet.postCredentialRequest(entry))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining(PROOF_ALGORITHMS)
                    .hasMessageContaining(excluded);

            // When the encrypted request reaches the Issuer independently of the Wallet's local check.
            request.withObject("proofs").putArray("jwt").add(proof.serialize());
            final var error = assertThrows(HttpClientErrorException.class,
                    () -> wallet.postCredentialRequestWithCustomPayload(entry, JSON.writeValueAsString(request)));

            // Then
            ApiErrorAssert.assertThat(error)
                    .hasStatus(400)
                    .hasError("invalid_proof")
                    .hasErrorDescription("Proof Signing Algorithm is not supported");
            final var body = JSON.readTree(error.getResponseBodyAsString());
            assertThat(body.has("credentials"))
                    .isFalse();
            assertThat(body.has("transaction_id"))
                    .isFalse();
            assertThat(issuer.manager().getStatusById(offer.getManagementId()).getStatus())
                    .isEqualTo(before)
                    .isNotEqualTo(CredentialStatusType.ISSUED);
            awaitStableIssuerCallbacks();
            assertThat(issuerCallbacks())
                    .filteredOn(callback -> offer.getOfferId().equals(callback.getSubjectId()))
                    .noneMatch(callback -> CredentialStatusType.ISSUED.getValue().equals(callback.getEvent()));

            // When the Wallet retries the same offer with a fresh nonce and the advertised algorithm.
            entry.setCNonce(wallet.collectCNonce(entry));
            useHolderProof(entry, allowed);
            final var credentials = wallet.getVerifiableCredentialFromIssuer(entry);

            // Then
            CredentialResponseAssert.assertThat(entry.getCredentialResponse())
                    .hasCode(200)
                    .isResponseEncrypted();
            assertThat(credentials)
                    .hasSize(1);
            final var accepted = SignedJWT.parse(entry.getLastRequestProofs().getFirst());
            assertThat(accepted.getHeader().getAlgorithm().getName())
                    .isEqualTo(allowed);
            assertThat(JdkSignature.verifies(accepted, accepted.getHeader().getJWK()))
                    .isTrue();
            final var credential = SignedJWT.parse(credentials.getFirst().split("~", 2)[0]);
            assertThat(credential.getHeader().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.ES256);
            final var binding = JWK.parse(JSON.readTree(credential.getPayload().toString()).at("/cnf/jwk").toString());
            assertThat(binding.computeThumbprint())
                    .isEqualTo(accepted.getHeader().getJWK().computeThumbprint());
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        }
    }

    @ParameterizedTest(name = "{0} batch and renewal")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1774",
            summary = "Verify every member of partial, full and renewed credential batches",
            description = """
                    Given a Wallet that trusts the configured assertion key.
                    When it collects partial and full batches and renews a full batch with a refresh token.
                    Then every original signature verifies and each batch has unique holder keys and status indexes.
                    Spec: OID4VCI 1.0 §§3.3.2 and 8, RFC 9901 §7. Renewal follows the product contract.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void issuance_whenCollectingAndRenewingBatches_thenAllMembersAreSigned(final String algorithm) throws Exception {
        // Given
        final var issuer = runningIssuer(algorithm);
        final var signer = trustIssuer(issuer);
        final var subject = CredentialSubjectFixtures.completeEmployeeProfile();
        for (int count : List.of(3, BATCH_SIZE - 1)) {
            final var partial = issuer.manager().createCredentialOffer(CONFIGURATION, subject);
            final var entry = wallet.collectOffer(toUri(partial.getOfferDeeplink()), count);
            assertThat(entry.getProofs()).hasSize(count);
            assertThat(signedMembers(entry, signer)).hasSize(count)
                    .extracting(jwt -> jwt.getSignature().toString()).doesNotHaveDuplicates();
            SdJwtBatchAssert.assertThat(entry.getIssuedCredentials()).haveUniqueHolderBindingKeys()
                    .haveUniqueStatusListIndexes().allHaveExactlyInAnyOrderDisclosures(subject);
            issuer.manager().verifyStatus(partial.getManagementId(), CredentialStatusType.ISSUED);
        }

        // When the Wallet renews a full batch with its refresh token.
        final var offer = issuer.manager().createCredentialOffer(CONFIGURATION, subject);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), BATCH_SIZE);
        assertThat(entry.getProofs()).hasSize(BATCH_SIZE);
        assertThat(signedMembers(entry, signer)).hasSize(BATCH_SIZE);
        final var proof = wallet.createDpopProof(entry.getIssuerTokenUri().toString(),
                wallet.collectDPoPNonce(entry),
                entry.getToken().getRefreshToken());
        entry.setToken(wallet.collectRefreshTokenWithDPoP(entry, proof));
        wallet.renewedCredentials(entry);

        // Then both sets of signed credentials must remain valid.
        assertThat(signedMembers(entry, signer)).hasSize(2 * BATCH_SIZE)
                .extracting(jwt -> jwt.getSignature().toString()).doesNotHaveDuplicates();
        for (int offset : List.of(0, BATCH_SIZE)) {
            SdJwtBatchAssert.assertThat(entry.getIssuedCredentials().subList(offset, offset + BATCH_SIZE))
                    .haveUniqueHolderBindingKeys().haveUniqueStatusListIndexes()
                    .allHaveExactlyInAnyOrderDisclosures(subject);
        }
        issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
    }

    @ParameterizedTest(name = "{0} deferred issuance")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1775",
            summary = "Deferred full and partial batches use the configured signing key after release",
            description = """
                    Given an incomplete deferred offer and an independently trusted assertion key.
                    When the Business Issuer completes the offer and the Wallet redeems its transaction.
                    Then credentials become available only after release and all signatures verify.
                    Spec: OID4VCI 1.0 §§8 and 9, RFC 9901 §7.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1B_CREATE_DEFERRED_VERIFIABLE_CREDENTIALS)
    void deferredIssuance_whenReleased_thenEveryCredentialIsSigned(final String algorithm) throws Exception {
        // Given
        final var issuer = runningIssuer(algorithm);
        final var signer = trustIssuer(issuer);
        final var subject = CredentialSubjectFixtures.completeEmployeeProfile();
        for (int count : List.of(3, BATCH_SIZE)) {
            final var offer = issuer.manager().createDeferredCredentialOffer(CONFIGURATION,
                    CredentialSubjectFixtures.mandatoryClaimsEmployeeProfile());
            final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), count);
            entry.createProofs(wallet.collectCNonce(entry));
            wallet.postCredentialRequest(entry);
            assertThat(entry.getIssuedCredentials()).isEmpty();
            assertThat(entry.getTransactionId()).isNotNull();
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.DEFERRED);

            // When
            issuer.manager().updateCredentialForDeferredFlowRequestCreation(offer.getManagementId(), subject);
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.READY);
            wallet.getCredentialFromTransactionId(entry);

            // Then
            assertThat(signedMembers(entry, signer)).hasSize(count)
                    .extracting(jwt -> jwt.getSignature().toString()).doesNotHaveDuplicates();
            SdJwtBatchAssert.assertThat(entry.getIssuedCredentials()).haveUniqueHolderBindingKeys()
                    .haveUniqueStatusListIndexes().allHaveExactlyInAnyOrderDisclosures(subject);
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        }
    }

    @ParameterizedTest(name = "{0} suspended renewal")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1776",
            summary = "A permitted renewal signs new credentials without lifting an existing suspension",
            description = """
                    Given the Business Issuer explicitly enables suspended renewals.
                    When the Wallet renews a suspended batch with new holder proofs.
                    Then every credential verifies with the same assertion key and the family remains suspended.
                    Spec: EIDOMNI-1086 and Swiss issuance profile §§14.5 and 14.6.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1E_RENEW_VERIFIABLE_CREDENTIALS)
    void renewal_whenSuspendedAndPermitted_thenSignsANewSuspendedBatch(final String algorithm) throws Exception {
        // Given
        final var issuer = startIssuer(algorithm, IssuerVariant.RENEWAL_PERMISSIVE_EXPERIMENTAL);
        try (var _ = issuer.container()) {
            final var signer = trustIssuer(issuer);
            final var offer = issuer.manager().createCredentialOffer(CONFIGURATION,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var original = wallet.collectOffer(toUri(offer.getOfferDeeplink()));
            assertThat(signedMembers(original, signer)).hasSize(BATCH_SIZE);
            issuer.manager().updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.SUSPENDED);
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.SUSPENDED);

            // When
            final var renewed = original.duplicate();
            wallet.renewedCredentials(renewed);

            // Then
            assertThat(signedMembers(renewed, signer)).hasSize(BATCH_SIZE);
            assertThat(renewed.getIssuedCredentials()).doesNotContainAnyElementsOf(original.getIssuedCredentials());
            SdJwtBatchAssert.assertThat(renewed.getIssuedCredentials()).haveUniqueHolderBindingKeys()
                    .haveUniqueStatusListIndexes().haveDisclosuresBoundToPayloadDigests();
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.SUSPENDED);
        }
    }

    private void assertSignedMetadata(final IssuerHandle issuer, final TrustedWalletSigner signer,
                                      final SwiyuDeeplink link, final String path, final String algorithm)
            throws ParseException {
        final var uri = URI.create(TestConstants.ISSUER_URL + path.replace("{tid}", link.getCredentialIssuerTenantId()));
        final var compact = restClient.get().uri(issuer.serviceLocation().getContextualizedUri(uri))
                .accept(MediaType.parseMediaType("application/jwt")).retrieve().body(String.class);
        final var document = signer.verify(compact, "openidvci-issuer-metadata+jwt", "swiss-profile-issuance:1.0.0");

        // Then
        final var claims = document.getJWTClaimsSet();
        final var expected = path.contains("{tid}") ? link.getCredentialIssuer() : TestConstants.ISSUER_URL;
        assertThat(claims.getSubject()).as(path).isEqualTo(expected);
        assertThat(claims.getIssueTime()).as(path).isNotNull();
        if (path.contains("openid-credential-issuer")) {
            assertThat(claims.getStringClaim("credential_issuer")).as(path).isEqualTo(expected);
            final var supported = JwtSupport.decodePayloadToJsonNode(compact)
                    .path("credential_configurations_supported").path(CONFIGURATION);
            assertThat(supported.path("credential_signing_alg_values_supported").size()).as(path).isOne();
            assertThat(supported.path("credential_signing_alg_values_supported").get(0).asString())
                    .as(path).isEqualTo(algorithm);
        } else {
            assertThat(claims.getStringClaim("issuer")).as(path).isEqualTo(expected);
            assertThat(claims.getStringListClaim("dpop_signing_alg_values_supported"))
                    .as(path).containsExactlyInAnyOrder("ES256", "Ed25519");
        }
    }

    private List<SignedJWT> signedMembers(final WalletBatchEntry entry, final TrustedWalletSigner signer) {
        return entry.getIssuedCredentials().stream()
                .map(sdJwt -> signer.verifySignature(sdJwt.split("~", 2)[0], "dc+sd-jwt", "swiss-profile-vc:1.0.0"))
                .toList();
    }

    private IssuerHandle startConfiguredIssuer(String credentialAlgorithm, MountableFile metadata)
            throws NoSuchAlgorithmException {
        final var image = IssuerVariant.COMPLETE.imageConfig(issuerImageConfig);
        image.setSurname("alg_" + UUID.randomUUID().toString().substring(0, 8));
        return issuers.start(new IssuerRuntimeFactory.StartRequest(IssuerVariant.COMPLETE,
                DidSigningFixtures.issuerIdentity("ES256", credentialAlgorithm), image,
                image.getBaseImage() + ":" + image.getImageTag(), metadata, null));
    }

    @SuppressWarnings("PMD.AvoidUsingOctalValues")
    private static MountableFile singleProofAlgorithm(Path directory, String algorithm) throws IOException {
        final var metadata = JSON.readTree(Files.readString(getResourcePath("issuer/metadata.json")));
        final var jwt = (ObjectNode) metadata.path("credential_configurations_supported").path(CONFIGURATION)
                .path("proof_types_supported").path("jwt");
        jwt.putArray(PROOF_ALGORITHMS).add(algorithm);
        final var file = Files.writeString(directory.resolve("metadata.json"), JSON.writeValueAsString(metadata));
        return MountableFile.forHostPath(file, 0444);
    }

    private static void useHolderProof(WalletBatchEntry entry, String algorithm) throws JOSEException {
        switch (algorithm) {
            case "ES256" -> entry.createProofs();
            case "Ed25519" -> {
                final var key = new OctetKeyPairGenerator(Curve.Ed25519).algorithm(JWSAlgorithm.Ed25519).generate();
                entry.setProofsFromJwt(List.of(JwtProof.ed25519(entry.getIssuerMetadata().getCredentialIssuer(),
                        entry.getCNonce(), key)));
            }
            default -> throw new IllegalArgumentException("Unsupported proof algorithm " + algorithm);
        }
    }

    private IssuerHandle runningIssuer(final String algorithm) throws NoSuchAlgorithmException {
        return runningIssuers.get(algorithm, () -> startIssuer(algorithm, IssuerVariant.COMPLETE));
    }

    private IssuerHandle startIssuer(final String algorithm, final IssuerVariant variant) throws NoSuchAlgorithmException {
        final var image = variant.imageConfig(issuerImageConfig);
        image.setSurname("batch_" + UUID.randomUUID().toString().substring(0, 8));
        return issuers.start(new IssuerRuntimeFactory.StartRequest(variant,
                DidSigningFixtures.issuerIdentity(algorithm, algorithm), image,
                image.getBaseImage() + ":" + image.getImageTag(),
                IssuerMetadataFixtures.signingMetadata(true, algorithm), null));
    }

    private TrustedWalletSigner trustIssuer(final IssuerHandle issuer) {
        final var signer = new TrustedWalletSigner(issuer.config().getIssuerAssertKeyId(),
                issuer.config().getKeyPair().getPublic());
        wallet.useIssuer(issuer);
        wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
        wallet.setTrustedIssuerMetadataSigner(signer);
        wallet.setTrustedCredentialSigner(signer);
        mockServices.serveOriginalStatusListToken(issuer.statusList().getStatusRegistryUrl());
        return signer;
    }
}
