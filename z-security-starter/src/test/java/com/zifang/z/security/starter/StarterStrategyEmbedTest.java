package com.zifang.z.security.starter;

import com.example.embedhost.StarterHostTestApplication;
import com.zifang.z.security.core.domain.SecurityPolicy;
import com.zifang.z.security.core.insight.SecurityInsightService;
import com.zifang.z.security.core.service.SecurityPipeline;
import com.zifang.z.security.core.strategy.SecurityStrategyService;
import com.zifang.z.security.core.strategy.StrategyDecisionView;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import javax.sql.DataSource;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * starter 嵌入式装配：策略决策（z-util-strategy）与数据计算（z-etl）联动 bean 自动装配验收。
 *
 * @author zifang
 */
@SpringBootTest(
        classes = StarterHostTestApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = {
                "z.base.db.security.url=jdbc:h2:mem:zsec_starter_strategy;MODE=MySQL;DB_CLOSE_DELAY=-1",
                "z.base.db.security.username=sa",
                "z.base.db.security.password="
        })
class StarterStrategyEmbedTest {

    @Autowired
    private SecurityStrategyService securityStrategyService;

    @Autowired
    private SecurityInsightService securityInsightService;

    @Autowired
    private SecurityPipeline securityPipeline;

    @Autowired
    private DataSource dataSourceSecurity;

    @BeforeEach
    void applySchema() throws Exception {
        SecurityTestSchema.apply(dataSourceSecurity);
    }

    @Test
    @DisplayName("宿主只放 starter jar ⇒ 策略决策服务 / 数据计算服务随流水线一并装配")
    void strategyAndInsightAssembled() {
        assertNotNull(securityStrategyService, "★ 策略决策服务必须自动装配（z-util-strategy）");
        assertNotNull(securityInsightService, "★ 数据计算服务必须自动装配（z-etl）");
        assertNotNull(securityPipeline, "★ 流水线必须自动装配");
    }

    @Test
    @DisplayName("装配出来的策略决策服务能装包评估，数据计算服务能汇总事件")
    void strategyAndInsightWork() {
        SecurityPolicy policy = SecurityPolicy.strict("P-EMBED", "SCENE-EMBED");
        securityStrategyService.install(policy);
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("maxLevelRank", 3);
        facts.put("hitCount", 1);
        StrategyDecisionView decision = securityStrategyService.evaluate("SCENE-EMBED", facts, "op-1");
        assertEquals("BLOCK", decision.action());

        List<Map<String, Object>> events = new ArrayList<>();
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("scene", "SCENE-EMBED");
        row.put("level", "L3");
        row.put("status", "BLOCKED");
        events.add(row);
        Map<String, Object> view = securityInsightService.overview(events);
        assertEquals(1L, view.get("events"));
        assertEquals(1L, view.get("blocked"));
        assertTrue(securityPipeline != null);
    }
}
