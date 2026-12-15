package com.zifang.z.security.core.strategy;

import com.zifang.util.strategy.Decision;
import com.zifang.util.strategy.DecisionOutcome;
import com.zifang.util.strategy.DecisionResult;
import com.zifang.util.strategy.TraceStep;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 策略决策的对外视图：结论 + 动作 + 可解释轨迹 + 试运行影子结论。
 *
 * <p>动作映射（策略引擎结论 ⇒ 流水线动作）：
 * <ul>
 *   <li>{@code REJECT} / {@code MANUAL} ⇒ {@code BLOCK}（拦截不出域）；</li>
 *   <li>{@code REVIEW} / {@code SCORE} ⇒ {@code MASK}（脱敏后放行）；</li>
 *   <li>{@code PASS} ⇒ {@code PASS}（原样放行）。</li>
 * </ul>
 *
 * @author zifang
 */
public final class StrategyDecisionView {

    private final String scene;
    private final String packageName;
    private final String currentVersion;
    private final String appliedVersion;
    private final String outcome;
    private final String action;
    private final String code;
    private final double score;
    private final List<String> tags;
    private final boolean hitGray;
    private final boolean controlReleased;
    private final String shadowOutcome;
    private final boolean shadowDiffers;
    private final List<Map<String, Object>> trace;

    private StrategyDecisionView(String scene, DecisionResult result) {
        Decision decision = result.decision();
        Decision shadow = result.shadow();
        this.scene = scene;
        this.packageName = result.packageName();
        this.currentVersion = result.currentVersion();
        this.appliedVersion = result.appliedVersion();
        this.outcome = decision.outcome() == null ? null : decision.outcome().name();
        this.action = actionOf(decision.outcome());
        this.code = decision.code();
        this.score = decision.score();
        this.tags = new ArrayList<>(decision.tags());
        this.hitGray = result.hitGray();
        this.controlReleased = result.controlReleased();
        this.shadowOutcome = shadow == null || shadow.outcome() == null ? null : shadow.outcome().name();
        this.shadowDiffers = result.shadowDiffers();
        this.trace = traceOf(decision);
    }

    /**
     * 构造视图。
     *
     * @param scene  场景码
     * @param result 引擎结果
     * @return 视图
     */
    public static StrategyDecisionView of(String scene, DecisionResult result) {
        return new StrategyDecisionView(scene, result);
    }

    /**
     * 结论 ⇒ 流水线动作。
     *
     * @param outcome 结论（可空 ⇒ PASS）
     * @return BLOCK / MASK / PASS
     */
    public static String actionOf(DecisionOutcome outcome) {
        if (outcome == null) {
            return "PASS";
        }
        switch (outcome) {
            case REJECT:
            case MANUAL:
                return "BLOCK";
            case REVIEW:
            case SCORE:
                return "MASK";
            default:
                return "PASS";
        }
    }

    private static List<Map<String, Object>> traceOf(Decision decision) {
        List<Map<String, Object>> steps = new ArrayList<>();
        if (decision.trace() == null) {
            return steps;
        }
        for (TraceStep step : decision.trace().steps()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("source", step.source());
            item.put("ruleId", step.ruleId());
            item.put("matched", step.matched());
            item.put("outcome", step.outcome() == null ? null : step.outcome().name());
            item.put("message", step.message());
            item.put("error", step.error());
            item.put("durationNanos", step.durationNanos());
            steps.add(item);
        }
        return steps;
    }

    public String scene() {
        return scene;
    }

    public String packageName() {
        return packageName;
    }

    public String currentVersion() {
        return currentVersion;
    }

    public String appliedVersion() {
        return appliedVersion;
    }

    public String outcome() {
        return outcome;
    }

    public String action() {
        return action;
    }

    public String code() {
        return code;
    }

    public double score() {
        return score;
    }

    public List<String> tags() {
        return tags;
    }

    public boolean hitGray() {
        return hitGray;
    }

    public boolean controlReleased() {
        return controlReleased;
    }

    public String shadowOutcome() {
        return shadowOutcome;
    }

    public boolean shadowDiffers() {
        return shadowDiffers;
    }

    public List<Map<String, Object>> trace() {
        return trace;
    }

    /**
     * 转成可序列化视图。
     *
     * @return 视图 Map
     */
    public Map<String, Object> toView() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("scene", scene);
        view.put("packageName", packageName);
        view.put("currentVersion", currentVersion);
        view.put("appliedVersion", appliedVersion);
        view.put("outcome", outcome);
        view.put("action", action);
        view.put("code", code);
        view.put("score", score);
        view.put("tags", tags);
        view.put("hitGray", hitGray);
        view.put("controlReleased", controlReleased);
        view.put("shadowOutcome", shadowOutcome);
        view.put("shadowDiffers", shadowDiffers);
        view.put("trace", trace);
        return view;
    }
}
