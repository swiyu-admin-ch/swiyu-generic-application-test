package ch.admin.bj.swiyu.swiyu_test_wallet.did_signing;

import org.testcontainers.containers.GenericContainer;

import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Lets the tests of one class share the containers they start themselves, one per signing configuration.
 *
 * <p>Only the most recently used containers stay up, because each one needs about 500 MB of Docker memory.
 */
final class RunningContainers<K, H> {

    static final int LIMIT = 2;

    @FunctionalInterface
    interface Starter<H> {
        H start() throws NoSuchAlgorithmException;
    }

    private final Map<K, H> handles = new LinkedHashMap<>(LIMIT, 0.75f, true);
    private final Function<H, GenericContainer<?>> container;

    RunningContainers(final Function<H, GenericContainer<?>> container) {
        this.container = container;
    }

    H get(final K configuration, final Starter<H> starter) throws NoSuchAlgorithmException {
        final H running = handles.get(configuration);
        if (running != null && container.apply(running).isRunning()) {
            return running;
        }
        handles.remove(configuration);
        if (handles.size() == LIMIT) {
            final K leastRecentlyUsed = handles.keySet().iterator().next();
            container.apply(handles.remove(leastRecentlyUsed)).stop();
        }
        final H started = starter.start();
        handles.put(configuration, started);
        return started;
    }

    void stopAll() {
        handles.values().forEach(handle -> container.apply(handle).stop());
        handles.clear();
    }
}
