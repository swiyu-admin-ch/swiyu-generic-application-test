package ch.admin.bj.swiyu.swiyu_test_wallet.util;

import lombok.experimental.UtilityClass;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

@UtilityClass
public class PathSupport {

    public static URI toUri(String url) {
        try {
            return new URI(url);
        } catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Map<String, String> splitQuery(URI uri) {
        Map<String, String> queryPairs = new LinkedHashMap<>();
        if (uri.getRawQuery() == null || uri.getRawQuery().isEmpty()) {
            return queryPairs;
        }

        // Split the raw form-encoded query before decoding. Encoded delimiters are part of a value.
        var queryParts = uri.getRawQuery().split("&");
        for (String queryPart : queryParts) {
            var keyValue = queryPart.split("=", 2);
            String key = URLDecoder.decode(keyValue[0], StandardCharsets.UTF_8);
            String value = keyValue.length > 1 ? URLDecoder.decode(keyValue[1], StandardCharsets.UTF_8) : "";
            if (queryPairs.putIfAbsent(key, value) != null) {
                throw new IllegalArgumentException("Repeated query parameter: " + key);
            }
        }
        return queryPairs;
    }
}
