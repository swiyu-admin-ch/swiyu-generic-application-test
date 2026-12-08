package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential;

import ch.admin.bj.swiyu.gen.verifier.model.DcqlClaimDto;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.Sha256Base64Url;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Chooses the Disclosures a Wallet presents for a DCQL query: the ones needed to reveal the requested claims, and no other
 * (OID4VP 1.0 §6.3 and §7 Claims Path Pointer, §15.4.2 only the strictly necessary claims; RFC 9901 §4.2 Disclosures).
 *
 * <p>Pure: it only reads the SD-JWT and the claim paths. A path element that is a string selects an object property, an
 * integer selects one array element, and {@code null} selects every array element.
 */
public final class DisclosureSelector {

    private static final int ARRAY_DISCLOSURE_PART_COUNT = 2;
    private static final int OBJECT_DISCLOSURE_PART_COUNT = 3;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private DisclosureSelector() {
    }

    private record SdJwtParts(String jwt, List<String> disclosures) {}

    /**
     * @param issuerSdJwt     the credential, {@code <Issuer-signed JWT>~<D1>~...~<DN>~}
     * @param requestedClaims the Claims Queries of the Credential Query (their {@code path})
     * @return {@code <Issuer-signed JWT>~<selected Disclosures>~}, ready for a Key Binding JWT to be appended
     */
    public static String select(final String issuerSdJwt, final List<DcqlClaimDto> requestedClaims) {
        final SdJwtParts parts = splitIssuedSdJwt(issuerSdJwt);
        final JsonNode payload = extractPayload(parts.jwt());

        final Map<String, List<Object>> digestToPath = buildDigestPathMap(payload, new ArrayList<>());
        augmentDigestMapFromDisclosures(parts.disclosures(), digestToPath);

        final List<String> selectedDisclosures = new ArrayList<>();
        for (String disclosure : parts.disclosures()) {
            if (matchesAnyRequestedPath(disclosure, digestToPath, requestedClaims)) {
                selectedDisclosures.add(disclosure);
            }
        }
        return rebuildSdJwt(parts.jwt(), selectedDisclosures);
    }


    /**
     * Resolves a normal Credential Query against the claims actually available in an issued SD-JWT.
     * Each returned path identifies a concrete matching value, including when the request uses an array wildcard.
     * An empty Optional means that at least one requested claim cannot be satisfied.
     */
    public static Optional<List<DcqlClaimDto>> matchingClaims(
            final String issuerSdJwt, final List<DcqlClaimDto> requestedClaims) {
        final var parts = splitIssuedSdJwt(issuerSdJwt);
        final var payload = extractPayload(parts.jwt());
        final var digestPaths = buildDigestPathMap(payload, new ArrayList<>());
        augmentDigestMapFromDisclosures(parts.disclosures(), digestPaths);
        final Map<List<Object>, JsonNode> values = new LinkedHashMap<>();
        indexClaimValues(payload, List.of(), values);
        for (String disclosure : parts.disclosures()) {
            final var path = resolveDisclosurePath(disclosure, digestPaths);
            if (!path.isEmpty()) {
                final var elements = decodeDisclosure(disclosure);
                indexClaimValues(MAPPER.valueToTree(elements.getLast()), path, values);
            }
        }

        final List<DcqlClaimDto> matches = new ArrayList<>();
        for (DcqlClaimDto requested : requestedClaims) {
            final var paths = values.entrySet().stream()
                    .filter(e -> e.getKey().size() == requested.getPath().size())
                    .filter(e -> compatiblePrefix(e.getKey(), requested.getPath()))
                    .filter(e -> matchesExpectedValue(e.getValue(), requested.getValues()))
                    .map(Map.Entry::getKey).toList();
            if (paths.isEmpty()) {
                return Optional.empty();
            }
            paths.forEach(path -> matches.add(new DcqlClaimDto().path(path)));
        }
        return Optional.of(matches);
    }

    private static boolean matchesExpectedValue(JsonNode actual, List<Object> expected) {
        return expected == null || expected.stream()
                .map(value -> (JsonNode) MAPPER.valueToTree(value))
                .anyMatch(value -> actual.isIntegralNumber() && value.isIntegralNumber()
                        ? actual.bigIntegerValue().equals(value.bigIntegerValue())
                        : actual.equals(value));
    }

    private static void indexClaimValues(JsonNode node, List<Object> path, Map<List<Object>, JsonNode> values) {
        if (isArrayDisclosure(node)) {
            return;
        }
        if (!path.isEmpty()) {
            values.put(path, node);
        }
        if (node.isObject()) {
            node.properties().stream()
                    .filter(property -> !"_sd".equals(property.getKey()) && !"_sd_alg".equals(property.getKey()))
                    .forEach(property -> indexClaimValues(property.getValue(), appendPath(path, property.getKey()), values));
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                indexClaimValues(node.get(i), appendPath(path, i), values);
            }
        }
    }

    private static SdJwtParts splitIssuedSdJwt(String issuerSdJwt) {
        String[] parts = issuerSdJwt.split("~", -1);

        return new SdJwtParts(parts[0], Arrays.stream(parts).skip(1).filter(part -> !part.isBlank()).toList());
    }

    /**
     * RFC 9901 §4.3.1: {@code <Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~}. Every part, including the
     * Issuer-signed JWT when no Disclosure is selected, is followed by a tilde, so that the Key Binding JWT appended
     * afterwards is a separate part and {@code sd_hash} covers the text up to and including the last tilde.
     */
    private static String rebuildSdJwt(String jwt, List<String> selectedDisclosures) {
        if (selectedDisclosures.isEmpty()) {
            return jwt + "~";
        }
        return jwt + "~" + String.join("~", selectedDisclosures) + "~";
    }

    private static JsonNode extractPayload(String jwt) {
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(jwtPayloadPart(jwt));
            return new ObjectMapper().readTree(decoded);
        } catch (JacksonException | IllegalArgumentException | IllegalStateException e) {
            throw new IllegalStateException("Unable to parse JWT payload", e);
        }
    }

    private static String jwtPayloadPart(final String jwt) {
        final String[] parts = jwt.split("\\.");
        if (parts.length < ARRAY_DISCLOSURE_PART_COUNT) {
            throw new IllegalStateException("Invalid JWT");
        }
        return parts[1];
    }

    private static List<Object> decodeDisclosure(String disclosure) {
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(disclosure);
            String json = new String(decoded, StandardCharsets.UTF_8);
            return new ObjectMapper().readValue(json, new tools.jackson.core.type.TypeReference<List<Object>>() {});
        } catch (JacksonException | IllegalArgumentException e) {
            throw new IllegalStateException("Invalid disclosure: " + disclosure, e);
        }
    }

    private static Map<String, List<Object>> buildDigestPathMap(JsonNode node, List<Object> currentPath) {
        final Map<String, List<Object>> result = new HashMap<>();
        if (node.isObject()) {
            indexObjectDigests(node, currentPath, result);
        } else if (node.isArray()) {
            indexArrayDigests(node, currentPath, result);
        }
        return result;
    }

    // Every stored digest keeps an independent snapshot of its parent path.
    @SuppressWarnings("PMD.AvoidInstantiatingObjectsInLoops")
    private static void indexObjectDigests(
            final JsonNode node, final List<Object> currentPath, final Map<String, List<Object>> result) {
        for (Map.Entry<String, JsonNode> entry : node.properties()) {
            final String key = entry.getKey();
            final JsonNode value = entry.getValue();
            if ("_sd".equals(key) && value.isArray()) {
                for (JsonNode digestNode : value) {
                    result.put(digestNode.asText(), new ArrayList<>(currentPath));
                }
            } else {
                result.putAll(buildDigestPathMap(value, appendPath(currentPath, key)));
            }
        }
    }

    private static void indexArrayDigests(
            final JsonNode node, final List<Object> currentPath, final Map<String, List<Object>> result) {
        for (int i = 0; i < node.size(); i++) {
            final JsonNode element = node.get(i);
            final List<Object> elementPath = appendPath(currentPath, i);
            if (isArrayDisclosure(element)) {
                result.put(element.get("...").asText(), elementPath);
            } else {
                result.putAll(buildDigestPathMap(element, elementPath));
            }
        }
    }

    private static boolean isArrayDisclosure(JsonNode node) {
        return node.isObject() && node.size() == 1 && node.has("...");
    }

    private static List<Object> appendPath(final List<Object> parentPath, final Object segment) {
        final List<Object> path = new ArrayList<>(parentPath);
        path.add(segment);
        return path;
    }

    private static void augmentDigestMapFromDisclosures(List<String> disclosures, Map<String, List<Object>> digestToPath) {
        boolean changed = true;
        while (changed) {
            changed = false;
            for (String disclosure : disclosures) {
                changed |= augmentDisclosure(disclosure, digestToPath);
            }
        }
    }

    private static boolean augmentDisclosure(final String disclosure, final Map<String, List<Object>> digestToPath) {
        final var valuePath = resolveDisclosurePath(disclosure, digestToPath);
        if (valuePath.isEmpty()) {
            return false;
        }
        final Object value = decodeDisclosure(disclosure).getLast();
        if (!(value instanceof Map<?, ?>) && !(value instanceof List<?>)) {
            return false;
        }
        boolean changed = false;
        final var nested = buildDigestPathMap(MAPPER.valueToTree(value), valuePath);
        for (var entry : nested.entrySet()) {
            if (digestToPath.putIfAbsent(entry.getKey(), entry.getValue()) == null) {
                changed = true;
            }
        }
        return changed;
    }

    private static boolean matchesAnyRequestedPath(
            String disclosure,
            Map<String, List<Object>> digestToPath,
            List<DcqlClaimDto> requestedClaims
    ) {
        final List<Object> actualPath = resolveDisclosurePath(disclosure, digestToPath);
        return !actualPath.isEmpty() && requestedClaims.stream()
                .map(DcqlClaimDto::getPath)
                .anyMatch(requestedPath -> requestedPath != null
                        && !requestedPath.isEmpty()
                        && compatiblePrefix(actualPath, requestedPath));
    }

    private static boolean compatiblePrefix(List<Object> actualPath, List<Object> requestedPath) {
        final int commonLength = Math.min(actualPath.size(), requestedPath.size());
        for (int i = 0; i < commonLength; i++) {
            final Object requested = requestedPath.get(i);
            final Object actual = actualPath.get(i);
            if (!(requested == null && actual instanceof Integer) && !Objects.equals(actual, requested)) {
                return false;
            }
        }
        return true;
    }

    private static List<Object> resolveDisclosurePath(
            String disclosure,
            Map<String, List<Object>> digestToPath
    ) {
        String digest = Sha256Base64Url.ofUsAscii(disclosure);
        List<Object> parentPath = digestToPath.get(digest);

        if (parentPath == null) {
            return List.of();
        }

        List<Object> parts = decodeDisclosure(disclosure);

        // Object property disclosure: [salt, key, value]
        if (parts.size() == OBJECT_DISCLOSURE_PART_COUNT) {
            Object key = parts.get(1);
            if (!(key instanceof String)) {
                throw new IllegalStateException("Invalid object disclosure key: " + key);
            }

            List<Object> fullPath = new ArrayList<>(parentPath);
            fullPath.add(key);
            return fullPath;
        }

        // Array element disclosure: [salt, value]
        if (parts.size() == ARRAY_DISCLOSURE_PART_COUNT) {
            return parentPath;
        }

        throw new IllegalStateException("Unexpected disclosure format: " + parts);
    }
}
