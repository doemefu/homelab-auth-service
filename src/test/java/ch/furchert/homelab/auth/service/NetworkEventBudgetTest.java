package ch.furchert.homelab.auth.service;

import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class NetworkEventBudgetTest {

    @Test
    void addressesOfOneIpv6Slash64ShareABucketAndRefillOverTime() {
        NetworkEventBudget budget = new NetworkEventBudget(60, 2);
        assertThat(budget.tryTake("2001:db8:0:1::1", 0)).isTrue();
        assertThat(budget.tryTake("2001:db8:0:1::2", 0)).isTrue();
        assertThat(budget.tryTake("2001:db8:0:1::3", 0)).isFalse();
        assertThat(budget.tryTake("2001:db8:0:2::1", 0)).isTrue();
        assertThat(budget.tryTake("192.0.2.1", 0)).isTrue();
        assertThat(budget.tryTake("2001:db8:0:1::4", TimeUnit.SECONDS.toNanos(1))).isTrue();
        assertThat(budget.size()).isEqualTo(3);
    }

    @Test
    void eventsWithoutAnIpShareOneBucket() {
        NetworkEventBudget budget = new NetworkEventBudget(60, 1);
        assertThat(budget.tryTake(null, 0)).isTrue();
        assertThat(budget.tryTake(null, 0)).isFalse();
    }

    @Test
    void mapIsBoundedAndForgetsTheLeastRecentlyUsedNetwork() {
        NetworkEventBudget budget = new NetworkEventBudget(60, 1);
        budget.tryTake("192.0.2.1", 0);
        budget.tryTake("192.0.2.2", 0);
        for (int i = 0; i < NetworkEventBudget.MAX_NETWORKS + 500; i++) {
            budget.tryTake("10.%d.%d.1".formatted(i / 256, i % 256), 0);
            assertThat(budget.tryTake("192.0.2.1", 0)).as("recently used, so still empty").isFalse();
        }
        assertThat(budget.size()).isEqualTo(NetworkEventBudget.MAX_NETWORKS);
        assertThat(budget.tryTake("192.0.2.2", 0)).as("forgotten, so full again").isTrue();
    }
}
