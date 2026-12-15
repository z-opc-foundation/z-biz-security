package com.zifang.z.security.core.strategy;

import com.zifang.util.strategy.DecisionOutcome;
import com.zifang.util.strategy.DecisionPackage;
import com.zifang.util.strategy.RunMode;
import com.zifang.util.strategy.rule.Conditions;
import com.zifang.util.strategy.rule.Effect;
import com.zifang.util.strategy.rule.MatchSpec;
import com.zifang.util.strategy.rule.Rule;
import com.zifang.z.security.core.domain.SecurityPolicy;
import com.zifang.z.security.sense.core.domain.SensitiveLevel;

/**
 * 把 z-security 的策略对象编译成 z-util-strategy 的决策包。
 *
 * <p>规则口径（与 {@code SecurityPipeline.shouldBlock} 的阈值判定同源）：
 * <ul>
 *   <li>{@code maxLevelRank >= 阈值权重} ⇒ REJECT（拦截，code=SENSITIVE_BLOCKED）；</li>
 *   <li>{@code hitCount >= 1} ⇒ REVIEW（脱敏，code=SENSITIVE_MASKED）；</li>
 *   <li>未命中任何规则 ⇒ PASS。</li>
 * </ul>
 * 阈值不拦（{@code blockThreshold} 为空/认不出）⇒ 不生成拦截规则（只保留脱敏规则）。
 *
 * @author zifang
 */
public final class SecurityPolicyDecisionPackages {

    /** 拦截规则 ID。 */
    public static final String RULE_BLOCK = "BLOCK-ABOVE-THRESHOLD";
    /** 脱敏规则 ID。 */
    public static final String RULE_MASK = "MASK-ON-HITS";

    private SecurityPolicyDecisionPackages() {
    }

    /**
     * 编译决策包。
     *
     * @param policy  安全策略
     * @param version 决策包版本
     * @param mode    运行模式（TRIAL = 试运行影子 / ACTIVE = 生效）
     * @return 决策包
     */
    public static DecisionPackage of(SecurityPolicy policy, String version, RunMode mode) {
        if (policy == null) {
            throw new IllegalArgumentException("policy must not be null");
        }
        DecisionPackage.Builder builder =
                DecisionPackage.builder("security-policy:" + policy.getScene(), version)
                        .runMode(mode)
                        // FIRST_MATCH：拦截规则优先级更高（10 < 20）先判；命中即停 ⇒ 结论与 code 一致
                        .matchSpec(MatchSpec.firstMatch());
        SensitiveLevel threshold = SensitiveLevel.fromCode(policy.getBlockThreshold());
        if (threshold != null) {
            builder.rule(Rule.builder(RULE_BLOCK)
                    .name("命中级别 ≥ 策略阈值 " + policy.getBlockThreshold() + " 即拦截")
                    .priority(10)
                    .condition(Conditions.gte(SecurityFacts.MAX_LEVEL_RANK, threshold.getWeight()))
                    .effect(Effect.of(DecisionOutcome.REJECT, "SENSITIVE_BLOCKED", 100, "blocked"))
                    .build());
        }
        builder.rule(Rule.builder(RULE_MASK)
                .name("有命中即脱敏")
                .priority(20)
                .condition(Conditions.gte(SecurityFacts.HIT_COUNT, 1))
                .effect(Effect.of(DecisionOutcome.REVIEW, "SENSITIVE_MASKED", 10, "masked"))
                .build());
        return builder.build();
    }
}
