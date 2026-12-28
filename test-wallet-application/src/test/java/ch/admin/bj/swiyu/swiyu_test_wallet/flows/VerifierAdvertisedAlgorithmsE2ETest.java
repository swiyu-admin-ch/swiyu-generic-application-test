package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationErrorResponseCode;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.did_signing.DidSigningFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.AfterParameterizedClassInvocation;
import org.junit.jupiter.params.BeforeParameterizedClassInvocation;
import org.junit.jupiter.params.Parameter;
import org.junit.jupiter.params.ParameterizedClass;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.client.HttpClientErrorException;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.ContainerUtil.getResourcePath;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

@UseIssuers(IssuerVariant.CRYPTO_AGILITY)
@UseWallet(dpop = true, encryption = true)
@ParameterizedClass(name = "[{index}] advertised SD-JWT {0}, KB-JWT {1}")
@CsvSource({"ES256, ES256", "ES256, Ed25519", "Ed25519, ES256", "Ed25519, Ed25519"})
class VerifierAdvertisedAlgorithmsE2ETest extends BaseTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String FORMAT = "/vp_formats_supported/dc+sd-jwt";
    private static final String SD_ALGS = "sd-jwt_alg_values";
    private static final String KB_ALGS = "kb-jwt_alg_values";

    @Parameter(0)
    String advertisedSd;

    @Parameter(1)
    String advertisedKb;

    @Autowired
    private IssuerRuntimeFactory issuers;
    @Autowired
    private VerifierRuntimeFactory verifiers;

    private IssuerHandle edIssuer;
    private VerifierHandle restrictedVerifier;
    private UUID verificationId;
    private RequestObject request;

    @BeforeAll
    void startEd25519Issuer() throws NoSuchAlgorithmException {
        final var image = IssuerVariant.DEFAULT.imageConfig(issuerImageConfig);
        image.setSurname("ed_" + UUID.randomUUID().toString().substring(0, 8));
        edIssuer = issuers.start(new IssuerRuntimeFactory.StartRequest(IssuerVariant.DEFAULT,
                DidSigningFixtures.issuerIdentity("ES256", "Ed25519"), image,
                image.getBaseImage() + ":" + image.getImageTag(),
                IssuerMetadataFixtures.signingMetadata(true, "Ed25519"), null));
    }

    @AfterAll
    void stopEd25519Issuer() {
        if (edIssuer != null) {
            edIssuer.container().stop();
            mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
        }
    }

    @BeforeParameterizedClassInvocation
    @SuppressWarnings("PMD.AvoidUsingOctalValues")
    void startVerifier(String sd, String kb, @TempDir Path directory) throws IOException, NoSuchAlgorithmException {
        final var metadata = JSON.readTree(Files.readString(getResourcePath("verifier/metadata.json")));
        final var format = (ObjectNode) metadata.at(FORMAT);
        format.putArray(SD_ALGS).add(sd);
        format.putArray(KB_ALGS).add(kb);
        final var file = Files.writeString(directory.resolve("metadata.json"), JSON.writeValueAsString(metadata));

        final var image = VerifierVariant.DEFAULT.imageConfig(verifierImageConfig);
        image.setSurname("vp_" + UUID.randomUUID().toString().substring(0, 8));
        restrictedVerifier = verifiers.start(new VerifierRuntimeFactory.StartRequest(VerifierVariant.DEFAULT,
                DidSigningFixtures.verifierIdentity("ES256"), image,
                image.getBaseImage() + ":" + image.getImageTag(), MountableFile.forHostPath(file, 0444)));
    }

    @AfterParameterizedClassInvocation
    void stopVerifier() {
        if (restrictedVerifier != null) {
            restrictedVerifier.container().stop();
        }
    }

    @BeforeEach
    void requestPresentationFromEitherIssuer() {
        wallet.useVerifier(restrictedVerifier);
        final var published = restClient.get()
                .uri(restrictedVerifier.serviceUrl() + "/oid4vp/api/openid-client-metadata.json")
                .retrieve().body(JsonNode.class);
        assertThat(published)
                .isNotNull();
        assertThat(published.at(FORMAT).path(SD_ALGS))
                .isEqualTo(JSON.valueToTree(List.of(advertisedSd)));
        assertThat(published.at(FORMAT).path(KB_ALGS))
                .isEqualTo(JSON.valueToTree(List.of(advertisedKb)));

        final var verification = createVerification(restrictedVerifier);
        verificationId = verification.getId();
        request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var signedFormat = request.getClientMetadata().getVpFormatsSupported().getDcPlusSdJwt();
        assertThat(signedFormat.getSdJwtAlgValues())
                .containsExactly(advertisedSd);
        assertThat(signedFormat.getKbJwtAlgValues())
                .containsExactly(advertisedKb);
    }

    @Test
    @XrayTest(key = "EIDOMNI-1796",
            summary = "Verifier accepts the advertised SD-JWT and KB-JWT combination",
            description = """
                    Given a Verifier advertising one algorithm per signature in its public and signed metadata.
                    When the Wallet presents a bound Credential using both advertised algorithms.
                    Then the Verifier succeeds and returns only the requested name.
                    Spec: OID4VP 1.0 §8.6 and Appendix B.3.4. Ed25519 is a product extension.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void presentation_whenBothSignaturesMatchTheirLists_thenSucceeds() throws JOSEException {
        // Given
        final var entry = issueCredential(advertisedSd, advertisedKb);
        final String presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        final var binding = JwtSupport.parse(SdJwtCredential.parse(presentation).keyBindingJwt().orElseThrow());
        assertThat(binding.getHeader().getAlgorithm().getName())
                .isEqualTo(advertisedKb);

        // When
        final var response = wallet.respondToVerificationWithVpTokens(request, List.of(presentation));

        // Then
        assertThat(response.getStatusCode().value())
                .isEqualTo(200);
        final var result = restrictedVerifier.manager().verifyState(verificationId, VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name",
                        List.of(CredentialSubjectFixtures.TEXT_MANDATORY_DEFAULT_VALUE))));
    }

    List<Arguments> incompatibleAlgorithms() {
        return List.of(
                Arguments.of(other(advertisedSd), advertisedKb, SD_ALGS),
                Arguments.of(advertisedSd, other(advertisedKb), KB_ALGS));
    }

    @ParameterizedTest(name = "[{index}] SD-JWT {0}, KB-JWT {1} outside {2}")
    @MethodSource("incompatibleAlgorithms")
    @XrayTest(key = "EIDOMNI-1797",
            summary = "Verifier rejects a valid signature outside its corresponding advertised algorithm list",
            description = """
                    Given the default Verifier accepts the same Credential and holder key with both algorithms enabled.
                    When a presentation has exactly one valid signature using an unadvertised algorithm.
                    Then the Verifier rejects the submission, persists FAILED and returns no disclosed claims.
                    Deviation: The Wallet submits the presentation despite the incompatible SD-JWT or KB-JWT algorithm.
                    Spec: OID4VP 1.0 §8.6 and Appendix B.3.4. Strict rejection is a product expectation.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    void presentation_whenOneSignatureUsesAnUnadvertisedAlgorithm_thenVerifierRejects(
            String sd, String kb, String incompatibleList) throws JOSEException {
        assumeFalse(SD_ALGS.equals(incompatibleList) && !advertisedSd.equals(sd) && advertisedKb.equals(kb),
                "Verifier returns HTTP 200 and SUCCESS for an SD-JWT algorithm outside sd-jwt_alg_values.");
        assumeFalse(KB_ALGS.equals(incompatibleList) && advertisedSd.equals(sd) && !advertisedKb.equals(kb),
                "Verifier returns HTTP 200 and SUCCESS for a KB-JWT algorithm outside kb-jwt_alg_values.");

        // Given the same Credential and holder key succeed when both algorithms are advertised.
        final var entry = issueCredential(sd, kb);
        final var control = createVerification(currentVerifier);
        wallet.useVerifier(currentVerifier);
        final var controlRequest = wallet.getVerificationRequestObject(control.getVerificationDeeplink());
        final var controlFormat = controlRequest.getClientMetadata().getVpFormatsSupported().getDcPlusSdJwt();
        assertThat(controlFormat.getSdJwtAlgValues())
                .contains(sd);
        assertThat(controlFormat.getKbJwtAlgValues())
                .contains(kb);
        final String controlPresentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, controlRequest);
        wallet.respondToVerification(controlRequest, controlPresentation);
        final var controlResult = verifierManager.verifyState(control.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(controlResult, DEFAULT_CREDENTIAL_ID, true, VALID);

        // Only the KB-JWT is regenerated for the restricted Verifier's audience and nonce.
        wallet.useVerifier(restrictedVerifier);
        final var credential = entry.heldCredential(0);
        final String presentation = credential.present(request.getClientId(), request.getNonce(),
                request.getDcqlQuery().getCredentials().getFirst().getClaims());
        final var binding = JwtSupport.parse(SdJwtCredential.parse(presentation).keyBindingJwt().orElseThrow());
        assertThat(binding.getHeader().getAlgorithm().getName())
                .isEqualTo(kb);
        assertThat(JdkSignature.verifies(binding, credential.holderPublicKey()))
                .as("Holder signature")
                .isTrue();
        assertThatThrownBy(() -> wallet.respondToVerificationWithVpTokens(request, List.of(presentation)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(incompatibleList);
        restrictedVerifier.manager().verifyState(verificationId, VerificationStatus.PENDING);

        // When the same presentation reaches the Verifier through the encrypted test transport.
        final var submission = submitEncrypted(presentation);
        final var result = restrictedVerifier.manager().getVerificationById(verificationId);

        // Then
        assertThat(submission.httpStatus())
                .as("Advertised SD-JWT %s, KB-JWT %s. Received SD-JWT %s, KB-JWT %s. Verifier state %s",
                        advertisedSd, advertisedKb, sd, kb, result.getState())
                .isEqualTo(400);
        assertThat(result.getState())
                .isEqualTo(VerificationStatus.FAILED);
        final var rejection = result.getWalletResponse();
        assertThat(rejection.getErrorCode())
                .as("A status list failure does not establish algorithm enforcement")
                .isNotNull()
                .isNotIn(VerificationErrorResponseCode.UNRESOLVABLE_STATUS_LIST,
                        VerificationErrorResponseCode.INVALID_TOKEN_STATUS_LIST);
        ApiErrorAssert.assertThat(submission.error())
                .hasError("invalid_transaction_data")
                .hasErrorCode(rejection.getErrorCode().getValue());
        assertThat(rejection.getDcqlResponse())
                .isNullOrEmpty();
        assertThat(rejection.getCredentialSubjectData())
                .isNullOrEmpty();
    }

    private Submission submitEncrypted(String presentation) {
        final String payload = JSON.writeValueAsString(Map.of("state", request.getState(),
                "vp_token", Map.of(DEFAULT_CREDENTIAL_ID, List.of(presentation))));
        try {
            final var response = wallet.respondToVerificationWithEncryptedPayload(request, payload);
            return new Submission(response.getStatusCode().value(), null);
        } catch (HttpClientErrorException rejected) {
            return new Submission(rejected.getStatusCode().value(), rejected);
        }
    }

    private ManagementResponse createVerification(VerifierHandle target) {
        return target.manager().verificationRequest()
                .acceptedIssuerDids(List.of(issuerConfig.getIssuerDid(), edIssuer.config().getIssuerDid()))
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
    }

    private WalletBatchEntry issueCredential(String sd, String kb) throws JOSEException {
        final var issuer = "Ed25519".equals(sd) ? edIssuer : issuer(IssuerVariant.CRYPTO_AGILITY);
        wallet.useIssuer(issuer);
        // Serve the Issuer's actual Status List Token for both key types.
        mockServices.serveOriginalStatusListToken(issuer.statusList().getStatusRegistryUrl());
        final var offer = issuer.manager().createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile());
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);
        entry.setCNonce(wallet.collectCNonce(entry));
        if ("Ed25519".equals(kb)) {
            final var key = new OctetKeyPairGenerator(Curve.Ed25519).algorithm(JWSAlgorithm.Ed25519)
                    .keyUse(KeyUse.SIGNATURE).keyID("ed25519-holder").generate();
            entry.setProofsFromJwt(List.of(JwtProof.ed25519(entry.getIssuerMetadata().getCredentialIssuer(),
                    entry.getCNonce(), key)));
        } else {
            entry.createProofs();
        }
        final String credential = wallet.getVerifiableCredentialFromIssuer(entry).getFirst();
        final var signed = JwtSupport.parse(SdJwtCredential.parse(credential).issuerSignedJwt());
        assertThat(signed.getHeader().getAlgorithm().getName())
                .isEqualTo(sd);
        assertThat(JdkSignature.verifies(signed, KeyUtil.createPublicJwk(issuer.config().getKeyPair().getPublic())))
                .as("Issuer signature")
                .isTrue();
        return entry;
    }

    private static String other(String algorithm) {
        return "ES256".equals(algorithm) ? "Ed25519" : "ES256";
    }

    private record Submission(int httpStatus, HttpClientErrorException error) { }
}
