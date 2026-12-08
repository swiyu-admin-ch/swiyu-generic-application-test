package ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt;

import lombok.experimental.UtilityClass;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

@UtilityClass
public class SdJwtParser {

    public static String header(final String sdJwt) {
        return decodeBase64Url(sdJwt.split("\\.")[0]);
    }

    public static String payload(final String sdJwt) {
        return decodeBase64Url(sdJwt.split("\\.")[1]);
    }

    public static List<String> disclosures(final String sdJwt) {
        return rawDisclosures(sdJwt).stream()
                .map(SdJwtParser::decodeBase64Url)
                .toList();
    }

    public static List<String> rawDisclosures(final String sdJwt) {
        return Arrays.stream(sdJwt.split("~"))
                .skip(1)
                .filter(p -> !p.contains("."))
                .filter(p -> !p.isBlank())
                .toList();
    }

    public static Optional<String> keyBindingJwt(final String sdJwt) {
        final String[] segments = sdJwt.split("~", -1);
        // RFC 9901 §4.3: the issuer JWT is first; the optional KB-JWT is the final
        // segment after a tilde. An issued SD-JWT ends in a tilde without a KB-JWT.
        if (segments.length < 2 || !segments[segments.length - 1].contains(".")) {
            return Optional.empty();
        }
        return Optional.of(segments[segments.length - 1]);
    }

    private static String decodeBase64Url(final String value) {
        return new String(
                Base64.getUrlDecoder().decode(value),
                StandardCharsets.UTF_8
        );
    }
}
