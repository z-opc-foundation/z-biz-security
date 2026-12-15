package com.zifang.z.security.core.strategy;

import com.zifang.util.strategy.DecisionEngine;
import com.zifang.util.strategy.DecisionPackage;
import com.zifang.util.strategy.DecisionResult;
import com.zifang.util.strategy.RunMode;
import com.zifang.util.strategy.TrafficPolicy;
import com.zifang.z.security.core.domain.SecurityPolicy;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 安全策略 × z-util-strategy 决策引擎联动服务（按场景各持一个决策引擎）。
 *
 * <p>把 {@code SecurityPolicy} 编译成决策包（{@link SecurityPolicyDecisionPackages}）装进决策引擎，
 * 于是安全策略从「一个静态阈值」升级为带<b>版本</b>、<b>试运行影子（TRIAL）</b>、
 * <b>灰度分流（ACTIVE + TrafficPolicy）</b>、<b>可解释轨迹（trace）</b>的决策资产。
 *
 * <p>⚠ 版本与灰度规则不在此重复实现 —— 全部委托给 z-util-strategy 的 {@link DecisionEngine}
 * （能力归属：协议/决策内核用共享件，不在业务仓另写一套）。
 *
 * @author zifang
 */
public class SecurityStrategyService {

    private final ConcurrentMap<String, DecisionEngine> engines = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, AtomicInteger> sequence = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, String> candidateModes = new ConcurrentHashMap<>();

    /**
     * 安装当前策略（ACTIVE，版本自动递增）。
     *
     * @param policy 安全策略
     * @return 场景状态视图
     */
    public synchronized Map<String, Object> install(SecurityPolicy policy) {
        String scene = requireScene(policy);
        String version = nextVersion(scene);
        DecisionPackage pkg = SecurityPolicyDecisionPackages.of(policy, version, RunMode.ACTIVE);
        engineOf(scene).install(pkg);
        candidateModes.remove(scene);
        return state(scene);
    }

    /**
     * 晋级候选策略：{@code trial=true} ⇒ 试运行（全流量影子，不生效）；
     * {@code trial=false} ⇒ 灰度（按 TrafficPolicy 分流真生效）。
     *
     * @param candidate 候选策略
     * @param version   候选版本（空 ⇒ 自动递增）
     * @param trial     是否试运行影子
     * @param percent   灰度比例（trial=false 时生效）
     * @param hashKey   灰度分流键名
     * @return 场景状态视图
     */
    public synchronized Map<String, Object> promote(SecurityPolicy candidate, String version, boolean trial,
                                                    int percent, String hashKey) {
        String scene = requireScene(candidate);
        DecisionEngine engine = engines.get(scene);
        if (engine == null || engine.currentPackage() == null) {
            throw new IllegalStateException("场景 " + scene + " 尚未安装当前策略，无法晋级候选策略");
        }
        String ver = version == null || version.isBlank() ? nextVersion(scene) : version.trim();
        RunMode mode = trial ? RunMode.TRIAL : RunMode.ACTIVE;
        DecisionPackage pkg = SecurityPolicyDecisionPackages.of(candidate, ver, mode);
        TrafficPolicy traffic = trial ? TrafficPolicy.none() : TrafficPolicy.of(percent, hashKey);
        engine.promote(pkg, traffic);
        candidateModes.put(scene, mode.name());
        return state(scene);
    }

    /**
     * 清掉候选策略（保留当前）。
     *
     * @param scene 场景码
     * @return 场景状态视图
     */
    public synchronized Map<String, Object> clearCandidate(String scene) {
        DecisionEngine engine = engines.get(scene);
        if (engine != null) {
            engine.clearCandidate();
        }
        candidateModes.remove(scene);
        return state(scene);
    }

    /**
     * 场景是否已安装决策包。
     *
     * @param scene 场景码
     * @return true = 已安装
     */
    public boolean isInstalled(String scene) {
        if (scene == null) {
            return false;
        }
        DecisionEngine engine = engines.get(scene);
        return engine != null && engine.currentPackage() != null;
    }

    /**
     * 用场景当前决策包评估事实。
     *
     * @param scene    场景码
     * @param facts    事实集
     * @param splitKey 分流键
     * @return 决策视图
     */
    public StrategyDecisionView evaluate(String scene, Map<String, Object> facts, Object splitKey) {
        DecisionEngine engine = scene == null ? null : engines.get(scene);
        if (engine == null || engine.currentPackage() == null) {
            throw new IllegalStateException("场景 " + scene + " 未安装策略决策包");
        }
        Map<String, Object> merged = new LinkedHashMap<>();
        if (facts != null) {
            merged.putAll(facts);
        }
        merged.putIfAbsent(SecurityFacts.SCENE, scene);
        DecisionResult result = engine.evaluate(merged, splitKey);
        return StrategyDecisionView.of(scene, result);
    }

    /**
     * 场景状态视图。
     *
     * @param scene 场景码
     * @return 状态
     */
    public Map<String, Object> state(String scene) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("scene", scene);
        DecisionEngine engine = scene == null ? null : engines.get(scene);
        boolean installed = engine != null && engine.currentPackage() != null;
        view.put("installed", installed);
        view.put("currentVersion", installed ? engine.currentPackage().version() : null);
        DecisionPackage candidate = engine == null ? null : engine.candidatePackage();
        view.put("candidateVersion", candidate == null ? null : candidate.version());
        view.put("candidateMode", candidate == null ? null : candidateModes.get(scene));
        view.put("trafficPercent", candidate == null || engine.trafficPolicy() == null
                ? 0 : engine.trafficPolicy().percent());
        return view;
    }

    private DecisionEngine engineOf(String scene) {
        return engines.computeIfAbsent(scene, s -> DecisionEngine.create());
    }

    private String nextVersion(String scene) {
        int n = sequence.computeIfAbsent(scene, s -> new AtomicInteger()).incrementAndGet();
        return "v" + n;
    }

    private static String requireScene(SecurityPolicy policy) {
        if (policy == null || policy.getScene() == null || policy.getScene().isBlank()) {
            throw new IllegalArgumentException("policy.scene 不能为空");
        }
        return policy.getScene();
    }
}
