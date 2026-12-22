package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.SdJwtCredential;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.jwk.JWK;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.web.client.HttpStatusCodeException;

import java.net.URI;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
@UseIssuers(IssuerVariant.DEFAULT)
@UseVerifiers(VerifierVariant.DEFAULT)
class VerifierIssuerDidTtlE2ETest extends BaseTest {

    private static final int ADVERTISED_TTL_SECONDS = 5;
    private static final Duration TTL_EXPIRY_CUSHION = Duration.ofMillis(750);
    private static final Duration DEFAULT_TTL_PROBE_WAIT = Duration.ofSeconds(3);

    private enum DidTtlScenario {
        ADVERTISED_TTL_CACHES_THEN_RE_RESOLVES(ADVERTISED_TTL_SECONDS),
        ZERO_TTL_DISABLES_CACHING(0),
        OMITTED_TTL_USES_DEFAULT(null),
        CHANGED_DID_LOG_USED_AFTER_ADVERTISED_TTL(ADVERTISED_TTL_SECONDS);

        private final Integer advertisedTtlSeconds;

        DidTtlScenario(final Integer advertisedTtlSeconds) {
            this.advertisedTtlSeconds = advertisedTtlSeconds;
        }
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @EnumSource(DidTtlScenario.class)
    @Disabled("Feature not implemented: EIDOMNI-1173")
    @XrayTest(key = "EIDOMNI-1616",
            summary = "Verifier re-resolves issuer DID documents when their advertised TTL expires",
            description = """
                    Given a Verifier using its default key cache and a Credential signed by an issuer DID whose did:webvh DID log advertises a TTL.
                    When the Verifier resolves the issuer DID document and evaluates Credentials before and after that TTL expires.
                    Then the Verifier reuses the cached DID document within the advertised TTL and re-resolves the DID log after it expires, so a revised DID log takes effect; a TTL of 0 disables caching and an omitted TTL uses the 3600-second default.
                    Deviation: in the changed-DID-log scenario, the Base Registry serves a modified did:webvh log whose assertion key was replaced without a valid log proof.
                    Spec: did:webvh 1.0 "Read (Resolve)" and "DID Method Parameters" (ttl); Swiss anchor profile "JWT Validation with cryptographic keys from DIDs"; OID4VP 1.0 §8.6.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    @SuppressWarnings("PMD.ControlFlowInTest") // Parameterized scenario branches and always restore the replaced DID log.
    void verification_whenIssuerDidTtlExpires_thenVerifierReResolvesIssuerDidDocument(
            final DidTtlScenario scenario
    ) {
        // Given
        final WalletBatchEntry batchEntry = issueBoundCredential();
        final IssuerConfig customIssuer = createIssuerWithAdvertisedTtl(scenario);
        mockServices.replaceDidLog(customIssuer.getIssuerDid(), customIssuer.getIssuerDidLog());
        batchEntry.replaceIssuedCredential(0,
                SdJwtCredential.parse(batchEntry.getVerifiableCredential(0)).resign()
                        .signedWith(customIssuer.getKeyPair())
                        .keyId(customIssuer.getIssuerAssertKeyId())
                        .issuer(customIssuer.getIssuerDid())
                        .withoutStatus()
                        .build()
                        .serialize()
        );
        final String issuerDid = customIssuer.getIssuerDid();
        final int requestsBefore = issuerDidDocumentRequests(issuerDid);

        try {
            // When
            final ManagementResponse firstVerification = present(batchEntry, issuerDid);
            final int requestsAfterFirstVerification = issuerDidDocumentRequests(issuerDid);

            // Then
            assertThat(requestsAfterFirstVerification)
                    .as("First verification must resolve the issuer DID document")
                    .isGreaterThan(requestsBefore);
            assertThat(firstVerification.getState())
                    .isEqualTo(VerificationStatus.SUCCESS);

            switch (scenario) {
                case ADVERTISED_TTL_CACHES_THEN_RE_RESOLVES -> {
                    final Instant expiryDeadline = Instant.now()
                            .plusSeconds(ADVERTISED_TTL_SECONDS)
                            .plus(TTL_EXPIRY_CUSHION);
                    final ManagementResponse cachedVerification = present(batchEntry, issuerDid);
                    assertThat(issuerDidDocumentRequests(issuerDid))
                            .as("Issuer DID document must be reused within the advertised TTL")
                            .isEqualTo(requestsAfterFirstVerification);
                    assertThat(cachedVerification.getState())
                            .isEqualTo(VerificationStatus.SUCCESS);

                    awaitPast(expiryDeadline, ADVERTISED_TTL_SECONDS + 4L);
                    final ManagementResponse reResolvedVerification = present(batchEntry, issuerDid);
                    assertThat(issuerDidDocumentRequests(issuerDid))
                            .as("Issuer DID document must be re-resolved after its advertised TTL expires")
                            .isGreaterThan(requestsAfterFirstVerification);
                    assertThat(reResolvedVerification.getState())
                            .isEqualTo(VerificationStatus.SUCCESS);
                    assertThat(verifierManager.getVerificationById(firstVerification.getId()))
                            .usingRecursiveComparison()
                            .isEqualTo(firstVerification);
                }
                case ZERO_TTL_DISABLES_CACHING -> {
                    final ManagementResponse secondVerification = present(batchEntry, issuerDid);
                    assertThat(issuerDidDocumentRequests(issuerDid))
                            .as("A ttl of 0 means the issuer DID document must not be cached")
                            .isGreaterThan(requestsAfterFirstVerification);
                    assertThat(secondVerification.getState())
                            .isEqualTo(VerificationStatus.SUCCESS);
                }
                case OMITTED_TTL_USES_DEFAULT -> {
                    final Instant probeDeadline = Instant.now().plus(DEFAULT_TTL_PROBE_WAIT);
                    awaitPast(probeDeadline, DEFAULT_TTL_PROBE_WAIT.toSeconds() + 2L);
                    final ManagementResponse secondVerification = present(batchEntry, issuerDid);
                    assertThat(issuerDidDocumentRequests(issuerDid))
                            .as("An omitted ttl defaults to 3600 seconds and remains cached")
                            .isEqualTo(requestsAfterFirstVerification);
                    assertThat(secondVerification.getState())
                            .isEqualTo(VerificationStatus.SUCCESS);
                }
                case CHANGED_DID_LOG_USED_AFTER_ADVERTISED_TTL -> {
                    final Instant expiryDeadline = Instant.now()
                            .plusSeconds(ADVERTISED_TTL_SECONDS)
                            .plus(TTL_EXPIRY_CUSHION);
                    // Deviation: the Base Registry serves a tampered DID log without a valid integrity proof.
                    mockServices.replaceDidLog(issuerDid, didLogWithTamperedAssertionKey(customIssuer));
                    final ManagementResponse cachedVerification = present(batchEntry, issuerDid);
                    assertThat(issuerDidDocumentRequests(issuerDid))
                            .as("Cached issuer DID document must still be used within the advertised TTL")
                            .isEqualTo(requestsAfterFirstVerification);
                    assertThat(cachedVerification.getState())
                            .isEqualTo(VerificationStatus.SUCCESS);

                    awaitPast(expiryDeadline, ADVERTISED_TTL_SECONDS + 4L);
                    final ManagementResponse verification = verifierManager.verificationRequest()
                            .acceptedIssuerDid(issuerDid)
                            .withDCQL()
                            .createManagementResponse();
                    final RequestObject requestObject = wallet.getVerificationRequestObject(
                            verification.getVerificationDeeplink()
                    );
                    final String presentation = batchEntry.createPresentationForSdJwtIndex(0, requestObject);
                    final HttpStatusCodeException rejection = assertThrows(
                            HttpStatusCodeException.class,
                            () -> wallet.respondToVerification(requestObject, presentation)
                    );
                    assertThat(rejection.getStatusCode().value())
                            .as("Tampered issuer DID log rejection HTTP status")
                            .isIn(400, 500);
                    assertThat(issuerDidDocumentRequests(issuerDid))
                            .as("Issuer DID document must be re-resolved after its advertised TTL expires")
                            .isGreaterThan(requestsAfterFirstVerification);
                    verifierManager.verifyHasNotState(
                            verification.getId(),
                            VerificationStatus.SUCCESS,
                            "The rejected verification must not reach the SUCCESS terminal state"
                    );
                    verifierManager.verifyState(
                            firstVerification.getId(),
                            VerificationStatus.SUCCESS,
                            "The successful verification must remain in its terminal state"
                    );
                }
            }
        } finally {
            mockServices.replaceDidLog(issuerDid, customIssuer.getIssuerDidLog());
        }
    }

    private WalletBatchEntry issueBoundCredential() {
        final var offer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT
        );
        return wallet.collectOffer(toUri(offer.getOfferDeeplink()));
    }

    private ManagementResponse present(final WalletBatchEntry batchEntry, final String acceptedIssuerDid) {
        final ManagementResponse verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(acceptedIssuerDid)
                .withDCQL()
                .createManagementResponse();
        final RequestObject requestObject = wallet.getVerificationRequestObject(
                verification.getVerificationDeeplink()
        );
        final String presentation = batchEntry.createPresentationForSdJwtIndex(0, requestObject);
        wallet.respondToVerification(requestObject, presentation);
        return verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
    }

    private IssuerConfig createIssuerWithAdvertisedTtl(final DidTtlScenario scenario) {
        final KeyPair authenticationKeys = KeyUtil.generateEC256KeyPair();
        final KeyPair assertionKeys = KeyUtil.generateEC256KeyPair();
        final URI registryEntry = URI.create("https://%s/api/v1/did/%s".formatted(
                MockServices.MOCKSERVER_HOST, UUID.randomUUID()));
        final JWK authenticationJwk = KeyUtil.createPublicJwk(authenticationKeys.getPublic());
        final JWK assertionJwk = KeyUtil.createPublicJwk(assertionKeys.getPublic());
        final String didLog = scenario.advertisedTtlSeconds == null
                ? DidLogUtil.createDidLog(authenticationJwk, assertionJwk, registryEntry)
                : DidLogUtil.createDidLog(authenticationJwk, assertionJwk, registryEntry,
                        scenario.advertisedTtlSeconds);
        final String did = DidLogUtil.getDidFromDidLog(didLog);

        return IssuerConfig.builder()
                .swiyuPartnerId(UUID.randomUUID().toString())
                .issuerRegistryEntry(registryEntry.toString())
                .issuerDid(did)
                .issuerDidLog(didLog)
                .mockServerUri("http://" + MockServices.MOCKSERVER_HOST)
                .issuerAssertKeyId(did + "#assert-key-01")
                .issuerAuthKeyId(did + "#auth-key-01")
                .issuerAssertKeyPemString(KeyUtil.getPrivateKeyPem(assertionKeys))
                .issuerAuthKeyPemString(KeyUtil.getPrivateKeyPem(authenticationKeys))
                .keyPair(assertionKeys)
                .build();
    }

    private String didLogWithTamperedAssertionKey(final IssuerConfig issuerConfig) {
        final JsonObject didLog = JsonParser.parseString(issuerConfig.getIssuerDidLog()).getAsJsonObject();
        final JsonObject didDocument = didLog.getAsJsonObject("state");
        final JsonArray verificationMethods = didDocument.getAsJsonArray("verificationMethod");
        final JWK tamperedAssertionKey = KeyUtil.createJWKFromKeyPair(KeyUtil.generateEC256KeyPair()).toPublicJWK();

        for (int i = 0; i < verificationMethods.size(); i++) {
            final JsonObject verificationMethod = verificationMethods.get(i).getAsJsonObject();
            if (issuerConfig.getIssuerAssertKeyId().equals(verificationMethod.get("id").getAsString())) {
                final JsonObject currentPublicJwk = verificationMethod.getAsJsonObject("publicKeyJwk");
                final JsonObject tamperedPublicJwk = JsonParser.parseString(tamperedAssertionKey.toJSONString())
                        .getAsJsonObject();
                if (currentPublicJwk.has("kid")) {
                    tamperedPublicJwk.add("kid", currentPublicJwk.get("kid"));
                }
                verificationMethod.add("publicKeyJwk", tamperedPublicJwk);
                return didLog.toString();
            }
        }

        throw new IllegalStateException("Issuer assertion key not found in DID log");
    }

    private int issuerDidDocumentRequests(final String issuerDid) {
        final String didId = issuerDid.substring(issuerDid.lastIndexOf(':') + 1);
        return mockServerClient.retrieveRecordedRequests(
                request()
                        .withMethod("GET")
                        .withPath("/api/v1/did/" + didId + "/did.jsonl")
        ).length;
    }

    private void awaitPast(final Instant deadline, final long maximumWaitSeconds) {
        await()
                .pollInterval(Duration.ofMillis(100))
                .atMost(Duration.ofSeconds(maximumWaitSeconds))
                .until(() -> Instant.now().isAfter(deadline));
    }
}
