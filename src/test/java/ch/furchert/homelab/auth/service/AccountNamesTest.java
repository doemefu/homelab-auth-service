package ch.furchert.homelab.auth.service;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class AccountNamesTest {

    private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    private final AtomicLong nanos = new AtomicLong();
    private final AccountNames names = new AccountNames(jdbcTemplate, nanos::get);

    @Test
    void comparesTrimmedAndWithoutCase() {
        when(jdbcTemplate.queryForList(anyString(), eq(String.class))).thenReturn(List.of("Alice", "bob"));
        assertThat(names.contains(" aLICE ")).isTrue();
        assertThat(names.contains("BOB")).isTrue();
        assertThat(names.contains("carol")).isFalse();
        assertThat(names.contains(null)).isFalse();
    }

    @Test
    void readsTheDatabaseAtMostOncePerSecond() {
        when(jdbcTemplate.queryForList(anyString(), eq(String.class)))
                .thenReturn(List.of("alice"), List.of("alice", "bob"));
        for (int i = 0; i < 1000; i++) {
            assertThat(names.contains("unknown-" + i)).isFalse();
        }
        assertThat(names.contains("bob")).isFalse();
        verify(jdbcTemplate, times(1)).queryForList(anyString(), eq(String.class));

        nanos.addAndGet(AccountNames.MAX_AGE_NANOS);
        assertThat(names.contains("bob")).isTrue();
        verify(jdbcTemplate, times(2)).queryForList(anyString(), eq(String.class));
    }

    @Test
    void failedReadIsRetriedAfterASecond() {
        when(jdbcTemplate.queryForList(anyString(), eq(String.class)))
                .thenThrow(new IllegalStateException("db down")).thenReturn(List.of("alice"));
        assertThat(names.contains("alice")).as("no successful read yet").isFalse();
        assertThat(names.contains("alice")).isFalse();
        verify(jdbcTemplate, times(1)).queryForList(anyString(), eq(String.class));
        nanos.addAndGet(AccountNames.MAX_AGE_NANOS);
        assertThat(names.contains("alice")).isTrue();
    }

    @Test
    void failedReadKeepsTheNamesOfTheLastSuccessfulOne() {
        when(jdbcTemplate.queryForList(anyString(), eq(String.class)))
                .thenReturn(List.of("alice")).thenThrow(new IllegalStateException("db down"));
        assertThat(names.contains("alice")).isTrue();
        nanos.addAndGet(AccountNames.MAX_AGE_NANOS);
        assertThat(names.contains("alice")).isTrue();
        assertThat(names.contains("bob")).isFalse();
        verify(jdbcTemplate, times(2)).queryForList(anyString(), eq(String.class));
    }

    @Test
    void theIntervalStartsAfterASlowRead() {
        when(jdbcTemplate.queryForList(anyString(), eq(String.class))).thenAnswer(inv -> {
            nanos.addAndGet(5 * AccountNames.MAX_AGE_NANOS);
            throw new IllegalStateException("timeout");
        });
        names.contains("alice");
        names.contains("alice");
        verify(jdbcTemplate, times(1)).queryForList(anyString(), eq(String.class));
    }
}
