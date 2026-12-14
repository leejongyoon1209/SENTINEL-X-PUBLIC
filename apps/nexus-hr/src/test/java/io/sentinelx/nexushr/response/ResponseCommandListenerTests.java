package io.sentinelx.nexushr.response;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.support.Acknowledgment;

class ResponseCommandListenerTests {
    @Test void acknowledgesOnlyAfterDurableResultPersistence(){
        var parser=mock(ResponseCommandParser.class);var enforcement=mock(RedisResponseEnforcement.class);
        var persistence=mock(ResponseResultPersistenceService.class);var acknowledgment=mock(Acknowledgment.class);
        var command=command();var result=new EnforcementResult("APPLIED","STRICT_RATE_LIMIT",Instant.now(),Instant.now().plusSeconds(900),"POLICY_APPLIED");
        when(parser.parse("payload")).thenReturn(command);when(enforcement.apply(command)).thenReturn(result);
        new ResponseCommandListener(parser,enforcement,persistence).receive("payload",acknowledgment);
        var order=inOrder(enforcement,persistence,acknowledgment);
        order.verify(enforcement).apply(command);order.verify(persistence).persist(command,result);order.verify(acknowledgment).acknowledge();
    }
    @Test void persistenceFailureLeavesCommandUnacknowledged(){
        var parser=mock(ResponseCommandParser.class);var enforcement=mock(RedisResponseEnforcement.class);
        var persistence=mock(ResponseResultPersistenceService.class);var acknowledgment=mock(Acknowledgment.class);
        var command=command();var result=new EnforcementResult("APPLIED","STRICT_RATE_LIMIT",Instant.now(),Instant.now().plusSeconds(900),"POLICY_APPLIED");
        when(parser.parse("payload")).thenReturn(command);when(enforcement.apply(command)).thenReturn(result);
        org.mockito.Mockito.doThrow(new IllegalStateException("database unavailable")).when(persistence).persist(command,result);
        assertThatThrownBy(()->new ResponseCommandListener(parser,enforcement,persistence).receive("payload",acknowledgment))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("persistence failed");
        org.mockito.Mockito.verifyNoInteractions(acknowledgment);
    }
    private static ResponseCommand command(){
        UUID id=UUID.randomUUID();return new ResponseCommand(id,id,Instant.now(),UUID.randomUUID(),1,
                UUID.randomUUID(),"STRICT_RATE_LIMIT","192.0.2.1",1,60,900,List.of("CRITICAL_RISK"));
    }
}
