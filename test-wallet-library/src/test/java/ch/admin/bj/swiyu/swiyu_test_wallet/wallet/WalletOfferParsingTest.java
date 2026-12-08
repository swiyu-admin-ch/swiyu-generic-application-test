package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.client.RestClient;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class WalletOfferParsingTest {

    @ParameterizedTest
    @ValueSource(strings = {"swiyu", "openid-credential-offer"})
    void offer_whenFormEncodedWithOpaqueValues_thenWalletPreservesThem(String scheme) {
        final var json = """
                {
                  "credential_issuer": "https://issuer.example:8443/tenant",
                  "credential_configuration_ids": ["example", "another"],
                  "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                      "pre-authorized_code": "opaque+abc%2F&=é"
                    }
                  }
                }
                """;
        final var link = URI.create(scheme + "://?hint=example&credential_offer="
                + URLEncoder.encode(json, StandardCharsets.UTF_8));
        final var wallet = new Wallet(RestClient.create(), null, null);
        final var entry = wallet.createWalletBatchEntry();

        entry.receiveDeepLinkAndValidateIt(link);

        assertThat(entry.getIssuerUri())
                .isEqualTo(URI.create("https://issuer.example:8443/tenant"));
        assertThat(entry.getPreAuthorizedCode())
                .isEqualTo("opaque+abc%2F&=é");
        assertThat(entry.getCredentialOffer().getCredentialConfiguraionId())
                .isEqualTo("example");
        assertThat(entry.getIssuerVCDeepLink())
                .isEqualTo(link);
    }

    @Test
    void requestUri_whenEncodedAndListedFirst_thenQueryKeepsCompleteUri() {
        final var requestUri = "https://verifier.example:8443/request?language=fr&context=a%2Fb";
        final var deeplink = URI.create("swiyu-verify://?request_uri="
                + URLEncoder.encode(requestUri, StandardCharsets.UTF_8)
                + "&client_id=decentralized_identifier%3Adid%3Aexample%3Averifier");

        assertThat(PathSupport.splitQuery(deeplink))
                .containsEntry("request_uri", requestUri)
                .containsEntry("client_id", "decentralized_identifier:did:example:verifier");
    }
    @Test
    void contextualizedRequestUri_whenAlreadyPercentEncoded_thenOnlyRoutingAddressChanges() {
        final var publicUri = URI.create("https://verifier.example:8443/path%2Fpart?context=a%2Fb&language=fr");
        final var context = new ServiceLocationContext("localhost", "9443");

        assertThat(context.getContextualizedUri(publicUri))
                .isEqualTo(URI.create("https://localhost:9443/path%2Fpart?context=a%2Fb&language=fr"));
    }
}
