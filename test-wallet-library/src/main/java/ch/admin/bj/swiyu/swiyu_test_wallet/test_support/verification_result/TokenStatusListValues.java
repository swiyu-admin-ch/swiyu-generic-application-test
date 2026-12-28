package ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result;

import lombok.experimental.UtilityClass;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Base64;
import java.util.Map;
import java.util.zip.InflaterInputStream;

import static org.assertj.core.api.Assertions.assertThat;

/** Token Status List values read from signed lists and Verifier credential evaluations. */
@UtilityClass
public class TokenStatusListValues {

    public static final int VALID = 0;
    public static final int REVOKED = 1;
    public static final int SUSPENDED = 2;

    /** Read the referenced entry independently of the products, following Token Status List draft 20 §4.1. */
    public static int statusAt(final Map<String, Object> list, final int index) throws IOException {
        assertThat(index).isNotNegative();
        assertThat(list.get("bits")).isIn(1L, 2L, 4L, 8L);
        final int bits = ((Number) list.get("bits")).intValue();
        final int offset = Math.multiplyExact(index, bits);
        final byte[] compressed = Base64.getUrlDecoder().decode((String) list.get("lst"));
        try (var stream = new InflaterInputStream(new ByteArrayInputStream(compressed))) {
            stream.skipNBytes(offset / Byte.SIZE);
            final int packed = stream.read();
            assertThat(packed).as("Status list entry %d", index).isNotNegative();
            return (packed >>> (offset % Byte.SIZE)) & ((1 << bits) - 1);
        }
    }
}
