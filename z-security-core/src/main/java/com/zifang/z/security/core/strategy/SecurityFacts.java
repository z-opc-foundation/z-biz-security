package com.zifang.z.security.core.strategy;

import com.zifang.z.security.core.domain.SecurityPolicy;
import com.zifang.z.security.sense.core.domain.SenseResult;
import com.zifang.z.security.sense.core.domain.SensitiveLevel;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 把一次识别的产出翻译成决策引擎（z-util-strategy）可消费的事实集。
 *
 * <p>事实口径（与 {@code SecurityPipeline} 的阈值判定同源）：
 * <ul>
 *   <li>{@code scene} —— 业务场景码；</li>
 *   <li>{@code maxLevelRank} —— 命中最高级别权重（1..4；无命中 0）；</li>
 *   <li>{@code hitCount} —— 命中条数；</li>
 *   <li>{@code thresholdRank} —— 策略拦截阈值权重（不拦 0）。</li>
 * </ul>
 *
 * @author zifang
 */
public final class SecurityFacts {

    /** 业务场景码。 */
    public static final String SCENE = "scene";
    /** 命中最高级别权重（1..4，无命中 0）。 */
    public static final String MAX_LEVEL_RANK = "maxLevelRank";
    /** 命中条数。 */
    public static final String HIT_COUNT = "hitCount";
    /** 策略拦截阈值权重（不拦 0）。 */
    public static final String THRESHOLD_RANK = "thresholdRank";

    private SecurityFacts() {
    }

    /**
     * 从识别结果与策略构造事实集。
     *
     * @param scene  场景码
     * @param sense  识别结果（可空）
     * @param policy 策略（可空）
     * @return 不可变语义的事实集（可继续 put 扩展）
     */
    public static Map<String, Object> from(String scene, SenseResult sense, SecurityPolicy policy) {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put(SCENE, scene);
        int rank = 0;
        if (sense != null && sense.getMaxLevel() != null) {
            rank = sense.getMaxLevel().getWeight();
        }
        facts.put(MAX_LEVEL_RANK, rank);
        int hits = sense == null || sense.getHits() == null ? 0 : sense.getHits().size();
        facts.put(HIT_COUNT, hits);
        SensitiveLevel threshold = policy == null ? null : SensitiveLevel.fromCode(policy.getBlockThreshold());
        facts.put(THRESHOLD_RANK, threshold == null ? 0 : threshold.getWeight());
        return facts;
    }
}
