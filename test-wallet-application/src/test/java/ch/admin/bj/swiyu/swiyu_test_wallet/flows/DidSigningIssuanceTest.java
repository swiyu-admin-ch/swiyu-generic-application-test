package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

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
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.SwiyuDeeplink;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;

import java.net.URI;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.List;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class DidSigningIssuanceTest extends BaseTest {

    private static final String CONFIGURATION = CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT;
    private static final int BATCH_SIZE = CredentialConfigurationFixtures.BATCH_SIZE;

    @Autowired
    private IssuerRuntimeFactory issuers;

    @AfterEach
    void restoreDefaultStatusList() {
        mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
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
        // Given
        final var issuer = startIssuer(algorithm, IssuerVariant.COMPLETE);
        try (var _ = issuer.container()) {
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
        final var issuer = startIssuer(algorithm, IssuerVariant.COMPLETE);
        try (var _ = issuer.container()) {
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
            final var proof = DPoPSupport.createDpopProofForToken(entry.getIssuerTokenUri().toString(),
                    wallet.collectDPoPNonce(entry), wallet.getDpopKeyPair(), wallet.getDpopPublicKey(),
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
        final var issuer = startIssuer(algorithm, IssuerVariant.COMPLETE);
        try (var _ = issuer.container()) {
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
                    .as(path).containsExactly("ES256");
        }
    }

    private List<SignedJWT> signedMembers(final WalletBatchEntry entry, final TrustedWalletSigner signer) {
        return entry.getIssuedCredentials().stream()
                .map(sdJwt -> signer.verifySignature(sdJwt.split("~", 2)[0], "dc+sd-jwt", "swiss-profile-vc:1.0.0"))
                .toList();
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
