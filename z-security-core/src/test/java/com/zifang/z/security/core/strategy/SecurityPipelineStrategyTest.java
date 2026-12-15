package com.zifang.z.security.core.strategy;

import com.zifang.z.audit.core.service.AuditService;
import com.zifang.z.audit.core.support.InMemoryAuditStore;
import com.zifang.z.mask.core.service.MaskService;
import com.zifang.z.mask.core.support.DefaultPolicies;
import com.zifang.z.security.core.domain.SecurityPolicy;
import com.zifang.z.security.core.domain.SecurityResult;
import com.zifang.z.security.core.domain.SecurityStage;
import com.zifang.z.security.core.service.SecurityPipeline;
import com.zifang.z.security.sense.core.service.SenseService;
import com.zifang.z.security.watermark.core.service.WatermarkService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 流水线 × 决策包联动验收：场景装了决策包 ⇒ 由决策包判并带回轨迹 / 影子；没装 ⇒ 原阈值判定不变。
 *
 * @author zifang
 */
class SecurityPipelineStrategyTest {

    /** 校验位通过的身份证（L3）。 */
    private static final String ID_CARD = "110101199003078515";
    /** Luhn 通过的银行卡号（L4）。 */
    private static final String BANK_CARD = "6222020200011122336";

    private final SenseService senseService = new SenseService();
    private final MaskService maskService = new MaskService(senseService, DefaultPolicies.policies());
    private final WatermarkService watermarkService = new WatermarkService();
    private final AuditService auditService = new AuditService(new InMemoryAuditStore());
    private final SecurityStrategyService strategyService = new SecurityStrategyService();
    private final SecurityPipeline pipeline = new SecurityPipeline(senseService, maskService,
            watermarkService, auditService, strategyService);

    private static SecurityPolicy maskOnly(String policyId, String scene, String threshold) {
        SecurityPolicy policy = new SecurityPolicy(policyId, scene);
        policy.setStages(new ArrayList<>(Arrays.asList(SecurityStage.SENSE, SecurityStage.MASK)));
        policy.setBlockThreshold(threshold);
        return policy;
    }

    @Test
    @DisplayName("★ 场景装了决策包（L3 拦）：策略对象写 L4 也只按决策包判 ⇒ 身份证（L3）被拦，结果带策略视图")
    void installedDecisionPackageGoverns() {
        strategyService.install(maskOnly("P-DECISION", "SCENE-STRAT", "L3"));
        SecurityResult result = pipeline.run("客户身份证 " + ID_CARD, maskOnly("P-RUN", "SCENE-STRAT", "L4"));

        assertEquals(SecurityResult.STATUS_BLOCKED, result.getStatus());
        Map<String, Object> strategy = result.getStrategy();
        assertNotNull(strategy, "拦截结果必须带策略决策视图");
        assertEquals("REJECT", strategy.get("outcome"));
        assertEquals("BLOCK", strategy.get("action"));
        assertEquals("v1", strategy.get("appliedVersion"));
        assertTrue(((java.util.List<?>) strategy.get("trace")).size() > 0, "必须带可解释轨迹");
        assertTrue(result.getBlockReason().contains("策略决策"));
    }

    @Test
    @DisplayName("试运行影子：当前 L3 拦继续生效，候选 L4 的结论只进 shadowOutcome")
    void trialShadowRecordedInResult() {
        strategyService.install(maskOnly("P-CUR", "SCENE-TRIAL", "L3"));
        strategyService.promote(maskOnly("P-NEXT", "SCENE-TRIAL", "L4"), "v2-trial", true, 0, null);

        SecurityResult result = pipeline.run("客户身份证 " + ID_CARD, maskOnly("P-RUN", "SCENE-TRIAL", "L4"));

        assertEquals(SecurityResult.STATUS_BLOCKED, result.getStatus(), "生效的仍是当前 L3 策略");
        Map<String, Object> strategy = result.getStrategy();
        assertNotNull(strategy);
        assertEquals("v1", strategy.get("appliedVersion"));
        assertEquals("REVIEW", strategy.get("shadowOutcome"));
        assertEquals(Boolean.TRUE, strategy.get("shadowDiffers"));
    }

    @Test
    @DisplayName("没装决策包的场景 ⇒ 原阈值判定不变（L4 策略下身份证只脱敏），不带策略视图")
    void noDecisionPackageKeepsLegacyThreshold() {
        SecurityResult result = pipeline.run("客户身份证 " + ID_CARD, maskOnly("P-RUN", "SCENE-PLAIN", "L4"));

        assertEquals(SecurityResult.STATUS_MASKED, result.getStatus());
        assertNull(result.getStrategy());
    }

    @Test
    @DisplayName("决策包是 L4 阈值 ⇒ 身份证（L3）只脱敏不拦（即使运行策略对象写 L3）")
    void decisionMaskOnly() {
        strategyService.install(maskOnly("P-L4", "SCENE-MASK", "L4"));
        SecurityResult result = pipeline.run("客户身份证 " + ID_CARD, maskOnly("P-RUN", "SCENE-MASK", "L3"));

        assertEquals(SecurityResult.STATUS_MASKED, result.getStatus(), "策略对象写 L3，但决策包 L4 生效");
        assertNotNull(result.getStrategy());
        assertEquals("MASK", result.getStrategy().get("action"));
    }

    @Test
    @DisplayName("决策包是 L4 阈值 ⇒ 银行卡（L4）仍拦（阈值是「≥ 该级别即拦」不是「超过」）")
    void decisionBlockAtL4() {
        strategyService.install(maskOnly("P-L4", "SCENE-MASK4", "L4"));
        SecurityResult result = pipeline.run("银行卡号 " + BANK_CARD, maskOnly("P-RUN", "SCENE-MASK4", "L4"));

        assertEquals(SecurityResult.STATUS_BLOCKED, result.getStatus());
        assertEquals("BLOCK", result.getStrategy().get("action"));
    }
}
