package ch.admin.bj.swiyu.swiyu_test_wallet.security;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.OAuthContainerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.ManagementAccessToken;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.DpopProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.web.client.HttpClientErrorException;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

@UseIssuers(IssuerVariant.MANAGEMENT_OAUTH)
@UseVerifiers(VerifierVariant.MANAGEMENT_OAUTH)
@UseWallet(dpop = true, encryption = true)
@Disabled("Story : EIDOMNI-1533")
class ManagementOAuthDpopE2ETest extends BaseTest {

    private static final String INVALID_DPOP_PROOF = "invalid_dpop_proof";
    private static final String INVALID_TOKEN = "invalid_token";
    private static final Duration OUTSIDE_TIME_WINDOW = Duration.ofMinutes(5);
    // Longer than the 60 seconds of clock skew the components tolerate.
    private static final Duration BEYOND_CLOCK_SKEW = Duration.ofMinutes(2);
    private static final String JWS_ALGORITHMS = "SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_JWSALGORITHMS";

    @Test
    @XrayTest(
            key = "EIDOMNI-1819",
            summary = "Business Issuer and Business Verifier complete a journey with DPoP-bound management tokens",
            description = """
                    Given a Credential Issuer and a Verifier that know their Authorization Server only by its issuer identifier
                    and run with the default OAuth, DPoP, and algorithm settings of the product.
                    When the Business Issuer and the Business Verifier send an ES256 access token bound to their DPoP key, with a
                    fresh proof on every Management API call, and the Wallet uses its own OID4VCI DPoP key.
                    Then the Credential is issued, verified with the requested data, and revoked.
                    Spec: RFC 9449 §4.3, §6.1, §7.1; RFC 8414 §3; product OAuth2 management configuration.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_S2_RETRIEVE_STATUS_LIST)
    @Tag(ReportingTags.UCI_C1_CREATE_A_GENERIC_CREDENTIAL_OFFER)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_M1_INITIATE_VERIFICATION_PROCESS)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void protectedJourney_whenBusinessesUseDpop_thenCredentialIsIssuedVerifiedAndRevoked() {
        // Given: the accepted algorithms are the ones of the product, not of the test environment.
        assertThat(issuerContainer.getEnvMap())
                .doesNotContainKey(JWS_ALGORITHMS);
        assertThat(verifierContainer.getEnvMap())
                .doesNotContainKey(JWS_ALGORITHMS);
        assertThat(issuerManager.getStatusListById(getCurrentStatusList().getId()).getStatusRegistryUrl())
                .isEqualTo(getCurrentStatusList().getStatusRegistryUrl());
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);

        // When: the Wallet collects the Credential with its own token and DPoP key.
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);

        // Then
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        assertThat(entry.getToken().getAccessToken())
                .isNotIn(issuerManagementAccessToken, verifierManagementAccessToken);

        // When
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(request, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request));

        // Then
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));

        // When
        issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.REVOKED);

        // Then
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.REVOKED);
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("deviatingProofs")
    @XrayTest(
            key = "EIDOMNI-1820",
            summary = "Management API rejects a DPoP proof that does not authorize the call",
            description = """
                    Given a Business System whose call to the Management API of the Credential Issuer or Verifier was accepted
                    with its DPoP-bound access token and a valid proof.
                    When an attacker sends the same call with a replayed proof, a proof of another key, a proof for another HTTP
                    method, a proof that is too old or from the future, or the DPoP-bound token with the Bearer scheme.
                    Then the component answers HTTP 401 with the matching error, its state does not change, and no callback is sent.
                    Deviation: one requirement of the DPoP proof or of its use is violated per case.
                    Spec: RFC 9449 §4.3, §7.1, §7.2, §11.1.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void managementRequest_whenDpopProofDeviates_thenRejectedWithoutSideEffect(
            final Component component,
            final ProofDeviation deviation) {
        // Given: the call is accepted with this token and proof, then its effect is undone.
        final ManagementCall call = managementCall(component);
        final JWK businessKey = DPoPSupport.generateKey(JWSAlgorithm.ES256);
        final String accessToken = mockServices.authorizationServer()
                .accessToken(component.audience)
                .boundTo(businessKey)
                .build();
        final String acceptedProof = call.proof(accessToken).signedWith(businessKey).build();
        assertThat(statusOf(call, "DPoP " + accessToken, acceptedProof))
                .isEqualTo(200);
        call.undo().run();
        final Object stateBefore = call.state().get();
        final int callbacksBefore = awaitStableCallbacks(component);

        // When
        final HttpClientErrorException refusal = switch (deviation) {
            case REPLAYED_PROOF -> refusalOf(call, "DPoP " + accessToken, acceptedProof);
            case PROOF_OF_ANOTHER_KEY -> refusalOf(call, "DPoP " + accessToken, call.proof(accessToken)
                    .signedWith(DPoPSupport.generateKey(JWSAlgorithm.ES256))
                    .build());
            case PROOF_FOR_ANOTHER_METHOD -> refusalOf(call, "DPoP " + accessToken, call.proof(accessToken)
                    .signedWith(businessKey)
                    .withHtm("POST")
                    .build());
            case PROOF_TOO_OLD -> refusalOf(call, "DPoP " + accessToken, call.proof(accessToken)
                    .signedWith(businessKey)
                    .withIssuedAt(Instant.now().minus(OUTSIDE_TIME_WINDOW))
                    .build());
            case PROOF_FROM_THE_FUTURE -> refusalOf(call, "DPoP " + accessToken, call.proof(accessToken)
                    .signedWith(businessKey)
                    .withIssuedAt(Instant.now().plus(OUTSIDE_TIME_WINDOW))
                    .build());
            case BOUND_TOKEN_AS_BEARER -> refusalOf(call, "Bearer " + accessToken, null);
        };

        // Then
        assertThat(refusal.getStatusCode().value())
                .isEqualTo(401);
        assertThat(refusal.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE))
                .startsWith(deviation.scheme)
                .contains("error=\"" + deviation.error + "\"");
        assertThat(call.state().get())
                .isEqualTo(stateBefore);
        assertThat(awaitStableCallbacks(component))
                .isEqualTo(callbacksBefore);
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("untrustedTokens")
    @XrayTest(
            key = "EIDOMNI-1821",
            summary = "Management API rejects an access token that was not issued for it",
            description = """
                    Given a Management API of the Credential Issuer or Verifier that accepts the token of its Business System.
                    When the same call presents, with a valid DPoP proof, the OID4VCI access token of a Wallet, the token of the
                    other Business System, a token signed by an unpublished key, a token of another Authorization Server, an
                    expired token, or a token signed with HS256 and the public key.
                    Then the component answers HTTP 401 with `invalid_token`, discloses nothing, and its state does not change.
                    Deviation: one requirement of the access token is violated per case.
                    Spec: RFC 9449 §7.1; RFC 6750 §3.1; RFC 7519 §4.1.1, §4.1.3, §4.1.4; RFC 8725 §2.1.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_P1_GET_JWT_FOR_ACCESSING)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void managementRequest_whenAccessTokenIsNotTrusted_thenRejected(
            final Component component,
            final UntrustedToken untrusted) {
        // Given: the call is accepted with the token of the Business System, then its effect is undone.
        final ManagementCall call = managementCall(component);
        final JWK clientKey = DPoPSupport.generateKey(JWSAlgorithm.ES256);
        final String trustedToken = trustedToken(component.audience, clientKey).build();
        assertThat(statusOf(call, "DPoP " + trustedToken, call.proof(trustedToken).signedWith(clientKey).build()))
                .isEqualTo(200);
        call.undo().run();
        final Object stateBefore = call.state().get();

        // When
        final HttpClientErrorException refusal = switch (untrusted) {
            case WALLET_TOKEN -> refusalOfWalletToken(call);
            case TOKEN_FOR_THE_OTHER_COMPONENT -> refusalOf(call, clientKey,
                    trustedToken(component.other().audience, clientKey).build());
            case SIGNED_BY_AN_UNPUBLISHED_KEY -> refusalOf(call, clientKey,
                    trustedToken(component.audience, clientKey).signedByAnotherKey().build());
            case ISSUED_BY_ANOTHER_SERVER -> refusalOf(call, clientKey,
                    trustedToken(component.audience, clientKey).withIssuer("https://attacker.example.com").build());
            case EXPIRED -> refusalOf(call, clientKey,
                    trustedToken(component.audience, clientKey).expiredAt(Instant.now().minus(BEYOND_CLOCK_SKEW)).build());
            case SIGNED_WITH_HS256 -> refusalOf(call, clientKey,
                    trustedToken(component.audience, clientKey).signedWithHs256AndThePublicKey().build());
        };

        // Then
        assertThat(refusal.getStatusCode().value())
                .isEqualTo(401);
        assertThat(refusal.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE))
                .contains("error=\"" + INVALID_TOKEN + "\"");
        assertThat(refusal.getResponseBodyAsString())
                .isEmpty();
        assertThat(call.state().get())
                .isEqualTo(stateBefore);
    }

    /** A call an attacker wants to make, and what the business observes when it has an effect. */
    private record ManagementCall(HttpMethod method, String url, String query, Supplier<Object> state, Runnable undo) {

        DpopProof.Builder proof(final String accessToken) {
            return DpopProof.forRequest(method.name(), url).accessToken(accessToken);
        }
    }

    private enum Component {
        ISSUER(OAuthContainerConfig.ISSUER_AUDIENCE),
        VERIFIER(OAuthContainerConfig.VERIFIER_AUDIENCE);

        private final String audience;

        Component(final String audience) {
            this.audience = audience;
        }

        Component other() {
            return this == ISSUER ? VERIFIER : ISSUER;
        }
    }

    private enum ProofDeviation {
        REPLAYED_PROOF("DPoP", INVALID_DPOP_PROOF),
        PROOF_OF_ANOTHER_KEY("DPoP", INVALID_DPOP_PROOF),
        PROOF_FOR_ANOTHER_METHOD("DPoP", INVALID_DPOP_PROOF),
        PROOF_TOO_OLD("DPoP", INVALID_DPOP_PROOF),
        PROOF_FROM_THE_FUTURE("DPoP", INVALID_DPOP_PROOF),
        BOUND_TOKEN_AS_BEARER("Bearer", INVALID_TOKEN);

        private final String scheme;
        private final String error;

        ProofDeviation(final String scheme, final String error) {
            this.scheme = scheme;
            this.error = error;
        }
    }

    private static Stream<Arguments> deviatingProofs() {
        return Stream.of(Component.values()).flatMap(component ->
                Stream.of(ProofDeviation.values()).map(deviation -> Arguments.of(component, deviation)));
    }

    private enum UntrustedToken {
        WALLET_TOKEN,
        TOKEN_FOR_THE_OTHER_COMPONENT,
        SIGNED_BY_AN_UNPUBLISHED_KEY,
        ISSUED_BY_ANOTHER_SERVER,
        EXPIRED,
        SIGNED_WITH_HS256
    }

    private static Stream<Arguments> untrustedTokens() {
        return Stream.of(Component.values()).flatMap(component ->
                Stream.of(UntrustedToken.values()).map(untrusted -> Arguments.of(component, untrusted)));
    }

    private ManagementAccessToken.Builder trustedToken(final String audience, final JWK dpopKey) {
        return mockServices.authorizationServer()
                .accessToken(audience)
                .boundTo(dpopKey);
    }

    private HttpClientErrorException refusalOf(final ManagementCall call, final JWK dpopKey, final String accessToken) {
        return refusalOf(call, "DPoP " + accessToken, call.proof(accessToken).signedWith(dpopKey).build());
    }

    /** The Wallet uses the token and the DPoP key it legitimately obtained from the Credential Issuer. */
    private HttpClientErrorException refusalOfWalletToken(final ManagementCall call) {
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        final String walletToken = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1).getToken().getAccessToken();
        return refusalOf(call, "DPoP " + walletToken, wallet.dpopProof(call.method().name(), call.url())
                .accessToken(walletToken)
                .build());
    }

    private ManagementCall managementCall(final Component component) {
        return component == Component.ISSUER ? suspendIssuedCredential() : readVerification();
    }

    private ManagementCall suspendIssuedCredential() {
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
        wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        return new ManagementCall(
                HttpMethod.PATCH,
                currentIssuer.serviceUrl() + "/management/api/credentials/" + offer.getManagementId() + "/status",
                "?credentialStatus=" + UpdateCredentialStatusRequestType.SUSPENDED,
                () -> issuerManager.getStatusById(offer.getManagementId()).getStatus(),
                () -> issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.ISSUED)
        );
    }

    private ManagementCall readVerification() {
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .createManagementResponse();
        return new ManagementCall(
                HttpMethod.GET,
                currentVerifier.serviceUrl() + "/management/api/verifications/" + verification.getId(),
                "",
                () -> verifierManager.getVerificationById(verification.getId()).getState(),
                () -> { }
        );
    }

    private int awaitStableCallbacks(final Component component) {
        return component == Component.ISSUER ? awaitStableIssuerCallbacks() : awaitStableVerifierCallbacks();
    }

    private HttpClientErrorException refusalOf(final ManagementCall call, final String authorization, final String proof) {
        return catchThrowableOfType(HttpClientErrorException.class, () -> statusOf(call, authorization, proof));
    }

    private int statusOf(final ManagementCall call, final String authorization, final String proof) {
        return restClient.method(call.method())
                .uri(call.url() + call.query())
                .headers(headers -> {
                    headers.set(HttpHeaders.AUTHORIZATION, authorization);
                    if (proof != null) {
                        headers.set("DPoP", proof);
                    }
                })
                .retrieve()
                .toBodilessEntity()
                .getStatusCode()
                .value();
    }
}
