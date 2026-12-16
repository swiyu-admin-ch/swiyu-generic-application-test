package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationErrorResponseCode;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.VerifiedVerificationRequest;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.Sha256Base64Url;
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
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpClientErrorException;

import java.io.IOException;
import java.net.URI;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.flows.DidSigningFixtures.compactJwt;
import static ch.admin.bj.swiyu.swiyu_test_wallet.flows.DidSigningFixtures.statusUpload;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.REVOKED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.SUSPENDED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.statusAt;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Reuses one Issuer per key combination and two Verifiers. Each row owns a fresh offer and four requests. */
@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class DidSigningLifecycleTest extends BaseTest {

    @Autowired
    private IssuerRuntimeFactory issuers;
    @Autowired
    private VerifierRuntimeFactory verifiers;

    private record IssuingKeys(IssuerHandle issuer, TrustedWalletSigner assertion, TrustedWalletSigner status) { }
    private record RequestKey(VerifierHandle verifier, TrustedWalletSigner signer) { }
    private record Decision(UUID id, VerificationStatus state, int status) { }

    private IssuingKeys active;
    private final Map<String, RequestKey> requestKeys = new HashMap<>();

    static Stream<Arguments> combinations() {
        final var algorithms = List.of("ES256", "Ed25519");
        return algorithms.stream().flatMap(credential -> algorithms.stream().flatMap(status ->
                algorithms.stream().flatMap(request -> algorithms.stream().map(holder ->
                        Arguments.of(credential, status, request, holder)))));
    }

    @AfterEach
    void restoreStatusList() {
        mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
    }

    @AfterAll
    void closeSigningContainers() {
        try {
            if (active != null) {
                active.issuer().container().stop();
            }
        } finally {
            requestKeys.values().forEach(key -> key.verifier().container().stop());
        }
    }

    @ParameterizedTest(name = "credential={0}, status={1}, request={2}, holder={3}")
    @MethodSource("combinations")
    @XrayTest(key = "EIDOMNI-1777",
            summary = "Four independent signing roles preserve credential status and previous verification decisions",
            description = """
                    Given separate credential, status, Request Object and holder keys using ES256 or Ed25519.
                    When the Wallet presents the same credential before and after suspension, reactivation and revocation.
                    Then the Verifier reports the published status and all earlier decisions retain their original value.
                    Spec: OID4VCI 1.0 §8.3 and F.1, OID4VP 1.0 §8.6, RFC 9901 §7.3, Swiss VC profile §5.1.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    void presentation_whenSigningRolesVary_thenEveryDecisionMatchesThePublishedStatus(
            final String credentialAlgorithm, final String statusAlgorithm,
            final String requestAlgorithm, final String holderAlgorithm) throws Exception {
        DidSigningFixtures.skipEd25519RequestObjectSigning(requestAlgorithm);

        // Given four independently selected keys and the actual DID documents served by the registry.
        final var keys = issuingKeys(credentialAlgorithm, statusAlgorithm);
        final var issuer = keys.issuer();
        final var requestKey = requestKey(requestAlgorithm);
        final var verifier = requestKey.verifier();
        final var registry = URI.create("http://%s:%d".formatted(mockServerContainer.getHost(),
                mockServerContainer.getServerPort()));
        final var documents = new PublishedDidKeys(restClient, registry);
        assertThat(documents.resolve(keys.assertion().keyId(), "assertionMethod").computeThumbprint())
                .isEqualTo(keys.assertion().publicKey().computeThumbprint());
        assertThat(documents.resolve(keys.status().keyId(), "authentication").computeThumbprint())
                .isEqualTo(keys.status().publicKey().computeThumbprint())
                .isNotEqualTo(keys.assertion().publicKey().computeThumbprint());
        assertThat(documents.resolve(requestKey.signer().keyId(), "authentication").computeThumbprint())
                .isEqualTo(requestKey.signer().publicKey().computeThumbprint());

        wallet.useComponents(issuer, verifier);
        wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
        wallet.setTrustedIssuerMetadataSigner(keys.assertion());
        wallet.setTrustedCredentialSigner(keys.assertion());
        final var statusUri = issuer.statusList().getStatusRegistryUrl();
        mockServices.serveOriginalStatusListToken(statusUri);
        final var offer = issuer.manager().createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile());

        // When the Wallet proves ownership and stores the original credential with the same holder key.
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
        final var proofNonce = wallet.collectCNonce(entry);
        createHolderProof(entry, holderAlgorithm, proofNonce);
        final var credential = wallet.getVerifiableCredentialFromIssuer(entry).getFirst();
        issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        final var holder = entry.heldCredential(0).holderPublicKey();
        assertHolderProof(entry, holderAlgorithm, proofNonce);
        final var signed = keys.assertion().verify(credential.split("~", 2)[0], "dc+sd-jwt", "swiss-profile-vc:1.0.0");
        assertThat(signed.getJWTClaimsSet().getIssuer()).isEqualTo(keys.assertion().did());
        final var claims = JwtSupport.decodePayloadToJsonNode(signed.serialize());
        assertThat(JWK.parse(claims.path("cnf").path("jwk").toString()).computeThumbprint())
                .isEqualTo(holder.computeThumbprint());
        final var reference = claims.path("status").path("status_list");
        assertThat(reference.path("uri").asString()).isEqualTo(statusUri);
        assertThat(reference.path("idx").isIntegralNumber()).isTrue();
        final int index = reference.path("idx").asInt();

        // Then inspect the original PUT and every fresh presentation, including prior terminal decisions.
        final var history = new ArrayList<Decision>();
        String previousList = null;
        for (final int status : List.of(VALID, SUSPENDED, VALID, REVOKED)) {
            previousList = assertPublishedStatus(keys, offer.getManagementId(), registry, index, status, previousList);
            final var verification = verifier.manager().verificationRequest()
                    .acceptedIssuerDid(issuer.config().getIssuerDid())
                    .withDCQL().jwtSecure().encrypted().createManagementResponse();
            final var request = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(),
                    requestKey.signer());
            final var supported = request.request().getClientMetadata().getVpFormatsSupported().getDcPlusSdJwt();
            assertThat(supported.getSdJwtAlgValues()).contains(credentialAlgorithm);
            assertThat(supported.getKbJwtAlgValues()).contains(holderAlgorithm);
            final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());
            final var binding = SignedJWT.parse(presentation.substring(presentation.lastIndexOf('~') + 1));
            assertThat(binding.getHeader().getAlgorithm().getName()).isEqualTo(holderAlgorithm);
            assertThat(binding.getHeader().getType().getType()).isEqualTo("kb+jwt");
            assertThat(binding.getJWTClaimsSet().getAudience()).containsExactly(request.request().getClientId());
            assertThat(binding.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo(request.request().getNonce());
            assertThat(binding.getJWTClaimsSet().getStringClaim("sd_hash"))
                    .isEqualTo(Sha256Base64Url.ofUsAscii(presentation.substring(0, presentation.lastIndexOf('~') + 1)));
            assertThat(JdkSignature.verifies(binding, holder)).isTrue();
            assertThat(wallet.respondToVerifiedRequest(request, presentation).getStatusCode().is2xxSuccessful())
                    .isTrue();
            assertDecisionHistory(verifier, history, verification.getId(), status);
        }
        assertThat(history).extracting(Decision::id).hasSize(4).doesNotHaveDuplicates();
    }

    @ParameterizedTest(name = "{0} damaged {1}")
    @CsvSource({"ES256, CREDENTIAL", "Ed25519, CREDENTIAL", "ES256, BINDING", "Ed25519, BINDING"})
    @XrayTest(key = "EIDOMNI-1778",
            summary = "The Verifier rejects damaged signatures on real credentials and Wallet presentations",
            description = """
                    Given the Wallet has collected and verified an original signed credential.
                    When one signature in the submitted presentation is invalid.
                    Then the Verifier returns HTTP 400 and stores the error for the affected object.
                    Deviation: Change one signature on a copy of the credential or its key binding.
                    Spec: RFC 9901 §§7.1 and 7.3, OID4VP 1.0 §8.6.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void presentation_whenOneSignatureIsInvalid_thenVerifierIdentifiesTheObject(
            final String algorithm, final SignatureTarget target) throws Exception {
        DidSigningFixtures.skipEd25519RequestObjectSigning(algorithm);

        // Given
        final var keys = issuingKeys(algorithm, algorithm);
        final var issuer = keys.issuer();
        final var requestKey = requestKey(algorithm);
        final var verifier = requestKey.verifier();
        wallet.useComponents(issuer, verifier);
        wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
        wallet.setTrustedIssuerMetadataSigner(keys.assertion());
        wallet.setTrustedCredentialSigner(keys.assertion());
        mockServices.serveOriginalStatusListToken(issuer.statusList().getStatusRegistryUrl());
        final var offer = issuer.manager().createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile());
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
        createHolderProof(entry, algorithm, wallet.collectCNonce(entry));
        final var original = SdJwtCredential.parse(wallet.getVerifiableCredentialFromIssuer(entry).getFirst());
        keys.assertion().verify(original.issuerSignedJwt(), "dc+sd-jwt", "swiss-profile-vc:1.0.0");
        final var verification = verifier.manager().verificationRequest().acceptedIssuerDid(keys.assertion().did())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var request = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(),
                requestKey.signer());

        // When the issuer signature changes the Wallet must bind the exact modified document.
        final var presentation = damagedPresentation(entry, original, request, target);
        final var expected = target.error;
        final var submitted = SdJwtCredential.parse(presentation);
        assertThat(JdkSignature.verifies(SignedJWT.parse(submitted.issuerSignedJwt()), keys.assertion().publicKey()))
                .isEqualTo(target != SignatureTarget.CREDENTIAL);
        final var binding = SignedJWT.parse(submitted.keyBindingJwt().orElseThrow());
        assertThat(binding.getHeader().getAlgorithm().getName()).isEqualTo(algorithm);
        assertThat(JdkSignature.verifies(binding, entry.heldCredential(0).holderPublicKey()))
                .isEqualTo(target != SignatureTarget.BINDING);
        final var error = assertThrows(HttpClientErrorException.class,
                () -> wallet.respondToVerifiedRequest(request, presentation));

        // Then
        ApiErrorAssert.assertThat(error).hasStatus(400).hasError("invalid_transaction_data")
                .hasDetail(expected.getValue()).hasErrorCode(expected.getValue());
        final var result = verifier.manager().verifyState(verification.getId(), VerificationStatus.FAILED);
        assertThat(result.getWalletResponse().getErrorCode()).isEqualTo(expected);
        assertThat(result.getWalletResponse().getCredentialSubjectData()).isNullOrEmpty();
        issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
    }

    private enum SignatureTarget {
        CREDENTIAL(VerificationErrorResponseCode.MALFORMED_CREDENTIAL),
        BINDING(VerificationErrorResponseCode.HOLDER_BINDING_MISMATCH);

        private final VerificationErrorResponseCode error;

        SignatureTarget(final VerificationErrorResponseCode error) {
            this.error = error;
        }
    }

    private void assertHolderProof(final WalletBatchEntry entry, final String holderAlgorithm,
                                   final String proofNonce) throws ParseException, JOSEException {
        final var holder = entry.heldCredential(0).holderPublicKey();
        assertThat(entry.getLastRequestProofs()).hasSize(1);
        final var proof = SignedJWT.parse(entry.getLastRequestProofs().getFirst());
        assertThat(proof.getHeader().getType().getType()).isEqualTo("openid4vci-proof+jwt");
        assertThat(proof.getHeader().getAlgorithm().getName()).isEqualTo(holderAlgorithm);
        assertThat(proof.getHeader().getJWK().computeThumbprint()).isEqualTo(holder.computeThumbprint());
        assertThat(proof.getJWTClaimsSet().getAudience()).containsExactly(entry.getIssuerMetadata().getCredentialIssuer());
        assertThat(proof.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo(proofNonce);
        assertThat(proof.getJWTClaimsSet().getIssueTime()).isNotNull();
        assertThat(JdkSignature.verifies(proof, holder)).isTrue();
    }

    private String assertPublishedStatus(final IssuingKeys keys, final UUID managementId, final URI registry,
                                         final int index, final int status, final String previousList)
            throws ParseException, IOException {
        final var issuer = keys.issuer();
        final var statusUri = issuer.statusList().getStatusRegistryUrl();
        final var upload = statusUpload(statusUri);
        if (previousList != null) {
            final int before = mockServerClient.retrieveRecordedRequests(upload).length;
            final var next = switch (status) {
                case SUSPENDED -> UpdateCredentialStatusRequestType.SUSPENDED;
                case REVOKED -> UpdateCredentialStatusRequestType.REVOKED;
                case VALID -> UpdateCredentialStatusRequestType.ISSUED;
                default -> throw new IllegalArgumentException("Unexpected credential status");
            };
            issuer.manager().updateState(managementId, next);
            issuer.manager().verifyStatus(managementId, CredentialStatusType.valueOf(next.name()));
            await().until(() -> mockServerClient.retrieveRecordedRequests(upload).length > before);
        }
        final var sent = mockServerClient.retrieveRecordedRequests(upload);
        assertThat(sent).isNotEmpty();
        final var original = compactJwt(sent[sent.length - 1]);
        final var token = keys.status().verify(original, "statuslist+jwt", "swiss-profile-vc:1.0.0");
        final var claims = token.getJWTClaimsSet();
        assertThat(claims.getSubject()).isEqualTo(statusUri);
        assertThat(claims.getIssuer()).isEqualTo(keys.status().did());
        assertThat(claims.getExpirationTime()).isNotNull();
        final var values = claims.getJSONObjectClaim("status_list");
        assertThat(statusAt(values, index)).isEqualTo(status);
        final var list = values.get("lst").toString();
        assertThat(list).isNotBlank().isNotEqualTo(previousList);
        assertThat(restClient.get().uri(registry.resolve(URI.create(statusUri).getPath()))
                .retrieve().body(String.class)).isEqualTo(original);
        return list;
    }

    private void assertDecisionHistory(final VerifierHandle verifier, final List<Decision> history,
                                       final UUID id, final int status) {
        history.add(new Decision(id,
                status == VALID ? VerificationStatus.SUCCESS : VerificationStatus.FAILED, status));
        for (final var decision : history) {
            final var result = verifier.manager().verifyState(decision.id(), decision.state());
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, decision.status() == VALID, decision.status());
        }
    }

    private String damagedPresentation(final WalletBatchEntry entry, final SdJwtCredential original,
                                       final VerifiedVerificationRequest request, final SignatureTarget target) {
        if (target == SignatureTarget.CREDENTIAL) {
            entry.replaceIssuedCredential(0, original.withCorruptedIssuerSignature().serialize());
            return entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request.request());
        }
        final var valid = wallet.createMatchingPresentation(request, entry.heldCredentials());
        return SdJwtCredential.parse(valid).withCorruptedKeyBindingSignature().serialize();
    }

    private void createHolderProof(final WalletBatchEntry entry, final String holderAlgorithm, final String proofNonce)
            throws JOSEException {
        entry.setCNonce(proofNonce);
        if ("Ed25519".equals(holderAlgorithm)) {
            final var pair = new OctetKeyPairGenerator(Curve.Ed25519).algorithm(JWSAlgorithm.Ed25519).generate();
            entry.setProofsFromJwt(List.of(JwtProof.ed25519(entry.getIssuerMetadata().getCredentialIssuer(),
                    entry.getCNonce(), pair)));
        } else {
            entry.createProofs();
        }
    }

    private IssuingKeys issuingKeys(final String credential, final String status) throws NoSuchAlgorithmException {
        if (active != null && active.issuer().container().isRunning()) {
            if (active.assertion().publicKey().getAlgorithm().getName().equals(credential)
                    && active.status().publicKey().getAlgorithm().getName().equals(status)) {
                return active;
            }
            active.issuer().container().stop();
        }
        final var statusKey = DidSigningFixtures.keyPair(status);
        final var assertion = DidSigningFixtures.keyPair(credential);
        final var config = IssuerConfig.createIssuerConfig(DidSigningFixtures.registryEntry(), statusKey, assertion);
        final var image = IssuerVariant.COMPLETE.imageConfig(issuerImageConfig);
        image.setSurname("matrix_" + UUID.randomUUID().toString().substring(0, 8));
        final var issuer = issuers.start(new IssuerRuntimeFactory.StartRequest(IssuerVariant.COMPLETE,
                config, image, image.getBaseImage() + ":" + image.getImageTag(),
                IssuerMetadataFixtures.signingMetadata(true, credential), null));
        active = new IssuingKeys(issuer, new TrustedWalletSigner(config.getIssuerAssertKeyId(), assertion.getPublic()),
                new TrustedWalletSigner(config.getIssuerAuthKeyId(), statusKey.getPublic()));
        return active;
    }

    private RequestKey requestKey(final String algorithm) throws NoSuchAlgorithmException {
        if (!requestKeys.containsKey(algorithm)) {
            final var auth = DidSigningFixtures.keyPair(algorithm);
            final var config = VerifierConfig.createVerifierConfig(DidSigningFixtures.registryEntry(), auth,
                    DidSigningFixtures.keyPair(algorithm));
            final var image = VerifierVariant.DEFAULT.imageConfig(verifierImageConfig);
            image.setSurname("matrix_" + UUID.randomUUID().toString().substring(0, 8));
            final var verifier = verifiers.start(new VerifierRuntimeFactory.StartRequest(VerifierVariant.DEFAULT, config,
                    image, image.getBaseImage() + ":" + image.getImageTag(), null));
            requestKeys.put(algorithm, new RequestKey(verifier,
                    new TrustedWalletSigner(config.getVerifierAuthKeyId(), auth.getPublic())));
        }
        return requestKeys.get(algorithm);
    }
}
