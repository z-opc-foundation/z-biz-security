package com.zifang.z.security.core.strategy;

import com.zifang.z.security.core.domain.SecurityPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 安全策略 × z-util-strategy 决策引擎联动验收。
 *
 * @author zifang
 */
class SecurityStrategyServiceTest {

    private final SecurityStrategyService service = new SecurityStrategyService();

    private static Map<String, Object> facts(int rank, int hits) {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put(SecurityFacts.MAX_LEVEL_RANK, rank);
        facts.put(SecurityFacts.HIT_COUNT, hits);
        return facts;
    }

    @Test
    @DisplayName("安装 L3 阈值策略 ⇒ L3 命中拦截、L2 命中脱敏、无命中放行，轨迹可解释")
    void installAndEvaluate() {
        service.install(SecurityPolicy.strict("P-E", "CONTRACT_EXPORT"));
        assertTrue(service.isInstalled("CONTRACT_EXPORT"));

        StrategyDecisionView blocked = service.evaluate("CONTRACT_EXPORT", facts(3, 1), "op-1");
        assertEquals("REJECT", blocked.outcome());
        assertEquals("BLOCK", blocked.action());
        assertEquals("SENSITIVE_BLOCKED", blocked.code());
        assertFalse(blocked.trace().isEmpty(), "决策必须带可解释轨迹");
        assertEquals("v1", blocked.appliedVersion());

        StrategyDecisionView masked = service.evaluate("CONTRACT_EXPORT", facts(2, 1), "op-1");
        assertEquals("REVIEW", masked.outcome());
        assertEquals("MASK", masked.action());
        assertEquals("SENSITIVE_MASKED", masked.code());

        StrategyDecisionView pass = service.evaluate("CONTRACT_EXPORT", facts(0, 0), "op-1");
        assertEquals("PASS", pass.outcome());
        assertEquals("PASS", pass.action());
    }

    @Test
    @DisplayName("阈值 L4 策略：L3 命中只脱敏不拦")
    void thresholdL4() {
        service.install(SecurityPolicy.lenient("P-V", "CONTRACT_VIEW"));
        StrategyDecisionView decision = service.evaluate("CONTRACT_VIEW", facts(3, 1), "op-1");
        assertEquals("REVIEW", decision.outcome());
        assertEquals("MASK", decision.action());
    }

    @Test
    @DisplayName("试运行（TRIAL）：当前策略仍生效，候选只进影子并标出差异")
    void trialShadow() {
        service.install(SecurityPolicy.strict("P-E", "SCENE-T"));
        SecurityPolicy looser = new SecurityPolicy("P-E", "SCENE-T");
        looser.setBlockThreshold("L4");
        Map<String, Object> state = service.promote(looser, "v-trial", true, 0, null);
        assertEquals("TRIAL", state.get("candidateMode"));
        assertEquals("v1", state.get("currentVersion"));
        assertEquals("v-trial", state.get("candidateVersion"));

        StrategyDecisionView d = service.evaluate("SCENE-T", facts(3, 1), "op-1");
        assertEquals("REJECT", d.outcome(), "生效结论必须来自当前策略");
        assertEquals("v1", d.appliedVersion());
        assertEquals("REVIEW", d.shadowOutcome(), "候选结论只进影子");
        assertTrue(d.shadowDiffers());
        assertFalse(d.hitGray());
    }

    @Test
    @DisplayName("灰度（ACTIVE + 100%）：候选真生效并标记 hitGray；清候选后回到当前")
    void canaryFullTraffic() {
        service.install(SecurityPolicy.strict("P-E", "SCENE-C"));
        SecurityPolicy looser = new SecurityPolicy("P-E", "SCENE-C");
        looser.setBlockThreshold("L4");
        service.promote(looser, "v-canary", false, 100, "operatorId");

        StrategyDecisionView d = service.evaluate("SCENE-C", facts(3, 1), "op-1");
        assertEquals("REVIEW", d.outcome());
        assertEquals("v-canary", d.appliedVersion());
        assertEquals("v1", d.currentVersion());
        assertTrue(d.hitGray());

        service.clearCandidate("SCENE-C");
        assertEquals("REJECT", service.evaluate("SCENE-C", facts(3, 1), "op-1").outcome());
    }

    @Test
    @DisplayName("守护：未安装场景评估报错；未装当前策略不能晋级")
    void guards() {
        assertFalse(service.isInstalled("NOPE"));
        assertThrows(IllegalStateException.class, () -> service.evaluate("NOPE", facts(3, 1), null));
        assertThrows(IllegalStateException.class,
                () -> service.promote(SecurityPolicy.strict("P-E", "NOPE"), "v2", true, 0, null));
    }

    @Test
    @DisplayName("不拦策略（blockThreshold=null）：只剩脱敏规则，L4 也不拦")
    void neverBlockPolicy() {
        SecurityPolicy never = new SecurityPolicy("P-N", "SCENE-N");
        never.setBlockThreshold(null);
        service.install(never);
        assertEquals("MASK", service.evaluate("SCENE-N", facts(4, 1), null).action());
    }
}
