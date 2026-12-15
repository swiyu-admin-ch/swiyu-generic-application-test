package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import ch.admin.eid.did_sidekicks.DidSidekicksException;
import ch.admin.eid.didresolver.Did;
import ch.admin.eid.didresolver.DidResolveException;
import com.google.gson.Gson;
import com.google.gson.JsonParser;
import com.nimbusds.jose.jwk.JWK;
import org.springframework.web.client.RestClient;

import java.net.URI;
import java.text.ParseException;
import java.util.Objects;

/** Resolve the published log and check the relationship selected by the test fixture. */
record PublishedDidKeys(RestClient client, URI registry) {

    JWK resolve(final String kid, final String relationship)
            throws DidResolveException, DidSidekicksException, ParseException {
        final int separator = kid.indexOf('#');
        final var did = kid.substring(0, separator);
        try (final var resolver = new Did(did)) {
            final var uri = registry.resolve(URI.create(resolver.getUrl()).getPath());
            final var log = Objects.requireNonNull(client.get().uri(uri).retrieve().body(String.class));
            try (final var document = resolver.resolve(log)) {
                if (!did.equals(document.getId()) || document.getDeactivated()) {
                    throw new IllegalStateException("Expected an active DID document");
                }
                verifyLogEntry(log, kid, relationship);
                return JWK.parse(new Gson().toJson(document.getKeyByMethodId(kid)));
            }
        }
    }

    private void verifyLogEntry(final String log, final String kid, final String relationship) {
        final var last = JsonParser.parseString(log.lines().filter(line -> !line.isBlank())
                .reduce((a, b) -> b).orElseThrow()).getAsJsonObject();
        final var proof = last.get("proof");
        final var suite = (proof.isJsonArray() ? proof.getAsJsonArray().get(0) : proof)
                .getAsJsonObject().get("cryptosuite").getAsString();
        if (!"eddsa-jcs-2022".equals(suite)) {
            throw new IllegalStateException("Unexpected DID log proof suite");
        }
        final var refs = last.getAsJsonObject("state").getAsJsonArray(relationship);
        if (refs == null || refs.asList().stream().map(ref -> ref.isJsonObject()
                        ? ref.getAsJsonObject().get("id").getAsString() : ref.getAsString())
                .noneMatch(id -> id.equals(kid) || id.equals(kid.substring(kid.indexOf('#'))))) {
            throw new IllegalStateException("DID key missing from " + relationship);
        }
    }
}
