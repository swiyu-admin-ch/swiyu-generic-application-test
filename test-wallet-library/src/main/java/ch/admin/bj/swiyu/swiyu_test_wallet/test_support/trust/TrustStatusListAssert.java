package ch.admin.bj.swiyu.swiyu_test_wallet.test_support.trust;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.TrustConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import lombok.experimental.UtilityClass;
import org.mockserver.client.MockServerClient;

import java.net.URI;
import java.util.regex.Pattern;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.statusAt;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockserver.model.HttpRequest.request;

/** Check the exact registry responses consumed during TP2 validation, without a second GET from the test. */
@UtilityClass
public class TrustStatusListAssert {

    public static void assertResolvedTrustStatus(final MockServerClient client, final String statement,
                                                 final TrustConfig registry, final String statusKid) {
        final var status = JwtSupport.decodePayloadToJsonNode(statement).path("status").path("status_list");
        final var uri = status.path("uri").asString();
        assertThat(status.path("idx").asInt(-1)).isZero();
        final var fetch = request().withMethod("GET").withPath(Pattern.quote(URI.create(uri).getPath()));
        final var signer = new TrustedWalletSigner(statusKid, registry.assertionPublicKey());
        assertThat(client.retrieveRecordedRequestsAndResponses(fetch))
                .as("The product must retrieve the status list linked to this statement")
                .isNotEmpty()
                .allSatisfy(exchange -> {
                    final var response = exchange.getHttpResponse();
                    assertThat(response.getStatusCode()).isEqualTo(200);
                    final var token = signer.verify(response.getBodyAsString(), "statuslist+jwt", "swiss-profile-vc:1.0.0");
                    final var claims = token.getJWTClaimsSet();
                    assertThat(claims.getSubject()).isEqualTo(uri);
                    assertThat(claims.getIssuer()).isEqualTo(registry.getTrustDid());
                    assertThat(claims.getExpirationTime()).isNotNull();
                    final var values = claims.getJSONObjectClaim("status_list");
                    assertThat(values).containsEntry("bits", 2L).containsKey("lst");
                    assertThat(statusAt(values, status.path("idx").asInt())).isEqualTo(VALID);
                });
    }
}
