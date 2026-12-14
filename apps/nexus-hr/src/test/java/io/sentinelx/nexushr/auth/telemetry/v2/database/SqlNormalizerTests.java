package io.sentinelx.nexushr.auth.telemetry.v2.database;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;

class SqlNormalizerTests {
    private final SqlNormalizer normalizer=new SqlNormalizer();
    @Test void literalAndBindChangesPreserveStructuralFingerprint(){
        assertThat(fp("select id from users where email='RAW_EMAIL_SENTINEL' and attempts=7"))
                .isEqualTo(fp("SELECT id FROM users WHERE email='other''value' AND attempts=999"));
        assertThat(fp("select id from users where email=?")).isEqualTo(fp(" select id FROM users where email = ? ;"));
    }
    @Test void commentsBooleansNullNumbersAndPostgresParametersAreDeterministic(){
        assertThat(fp("/* secret */ select * from t where enabled=true and deleted_at is null and id=$1 -- tail"))
                .isEqualTo(fp("SELECT * FROM t WHERE enabled=FALSE AND deleted_at IS NULL AND id=$9"));
    }
    @Test void temporalBinaryAndDollarQuotedLiteralsUseTypedPlaceholders(){
        assertThat(fp("select date '2026-01-01', x'CAFE', $$RAW_TOKEN_SENTINEL$$"))
                .isEqualTo(fp("SELECT date '2030-12-31', X'BEEF', $$different$$"));
    }
    @Test void structuralDifferencesAndOperationsRemainDistinct(){
        assertThat(fp("select id from users where id=?")).isNotEqualTo(fp("select id from tenants where id=?"));
        assertThat(normalizer.normalize("insert into t(id) values (?)").operation()).isEqualTo("INSERT");
        assertThat(normalizer.normalize("update t set x=? where id=?").operation()).isEqualTo("UPDATE");
        assertThat(normalizer.normalize("delete from t where id=?").operation()).isEqualTo("DELETE");
    }
    @Test void malformedInputFailsClosedWithoutFingerprint(){var result=normalizer.normalize("select 'unterminated");assertThat(result.status()).isEqualTo("FAILED");assertThat(result.fingerprint()).isNull();assertThat(result.version()).isNull();}
    private String fp(String sql){var result=normalizer.normalize(sql);assertThat(result.status()).isEqualTo("NORMALIZED");return result.fingerprint();}
}
