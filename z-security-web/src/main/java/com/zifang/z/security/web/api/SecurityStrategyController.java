package com.zifang.z.security.web.api;

import com.zifang.z.security.core.domain.SecurityPolicy;
import com.zifang.z.security.core.service.SecurityPolicyRegistry;
import com.zifang.z.security.core.strategy.SecurityStrategyService;
import com.zifang.z.security.core.strategy.StrategyDecisionView;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 安全策略决策端点（z-util-strategy 联动面）。
 *
 * <p>把场景策略以「决策包」形态装进决策引擎：当前策略生效、候选策略可试运行（TRIAL，只出影子）
 * 或灰度（ACTIVE + percent）⇔ 每次评估都带回可解释轨迹。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/z-team/api/biz/security/strategy")
public class SecurityStrategyController {

    private final ObjectProvider<SecurityStrategyService> strategyProvider;
    private final ObjectProvider<SecurityPolicyRegistry> registryProvider;

    /**
     * 构造。
     *
     * @param strategyProvider 策略决策服务提供者
     * @param registryProvider 策略注册表提供者
     */
    public SecurityStrategyController(ObjectProvider<SecurityStrategyService> strategyProvider,
                                      ObjectProvider<SecurityPolicyRegistry> registryProvider) {
        this.strategyProvider = strategyProvider;
        this.registryProvider = registryProvider;
    }

    /**
     * 查场景策略决策状态（当前版本 / 候选版本 / 运行模式 / 灰度比例）。
     *
     * @param scene 场景码
     * @return 状态
     */
    @GetMapping("/{scene}")
    public ResponseEntity<Map<String, Object>> state(@PathVariable String scene) {
        SecurityStrategyService service = strategyProvider.getIfAvailable();
        if (service == null) {
            return ResponseEntity.status(503).body(error("策略决策服务未装配"));
        }
        return ResponseEntity.ok(ok(service.state(scene)));
    }

    /**
     * 把注册表里的场景策略安装为当前决策包（ACTIVE）。
     *
     * @param scene 场景码
     * @return 状态
     */
    @PostMapping("/install/{scene}")
    public ResponseEntity<Map<String, Object>> install(@PathVariable String scene) {
        SecurityStrategyService service = strategyProvider.getIfAvailable();
        SecurityPolicyRegistry registry = registryProvider.getIfAvailable();
        if (service == null || registry == null) {
            return ResponseEntity.status(503).body(error("策略决策服务或策略注册表未装配"));
        }
        SecurityPolicy policy = registry.resolve(scene);
        Map<String, Object> body = ok(service.install(policy));
        body.put("policyId", policy.getPolicyId());
        body.put("blockThreshold", policy.getBlockThreshold());
        return ResponseEntity.ok(body);
    }

    /**
     * 晋级候选策略：{@code trial=true}（默认）试运行影子；{@code trial=false} 按 percent 灰度。
     * 可覆盖 {@code blockThreshold}（null / 空 = 不拦）。
     *
     * @param scene   场景码
     * @param request 请求体（blockThreshold / trial / percent / hashKey / version）
     * @return 状态
     */
    @PostMapping("/promote/{scene}")
    public ResponseEntity<Map<String, Object>> promote(@PathVariable String scene,
                                                       @RequestBody(required = false) Map<String, Object> request) {
        SecurityStrategyService service = strategyProvider.getIfAvailable();
        SecurityPolicyRegistry registry = registryProvider.getIfAvailable();
        if (service == null || registry == null) {
            return ResponseEntity.status(503).body(error("策略决策服务或策略注册表未装配"));
        }
        SecurityPolicy base = registry.resolve(scene);
        SecurityPolicy candidate = copyOf(base);
        if (request != null && request.containsKey("blockThreshold")) {
            Object threshold = request.get("blockThreshold");
            candidate.setBlockThreshold(threshold == null || String.valueOf(threshold).isBlank()
                    ? null : String.valueOf(threshold));
        }
        boolean trial = request == null || request.get("trial") == null
                || Boolean.parseBoolean(String.valueOf(request.get("trial")));
        int percent = request == null || request.get("percent") == null ? 0 : toInt(request.get("percent"));
        String hashKey = request == null || request.get("hashKey") == null ? null : String.valueOf(request.get("hashKey"));
        String version = request == null || request.get("version") == null ? null : String.valueOf(request.get("version"));
        try {
            return ResponseEntity.ok(ok(service.promote(candidate, version, trial, percent, hashKey)));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return ResponseEntity.badRequest().body(error(e.getMessage()));
        }
    }

    /**
     * 用场景当前决策包评估事实。
     *
     * @param scene 场景码
     * @param facts 事实集（maxLevelRank / hitCount / splitKey 等）
     * @return 决策视图
     */
    @PostMapping("/evaluate/{scene}")
    public ResponseEntity<Map<String, Object>> evaluate(@PathVariable String scene,
                                                        @RequestBody(required = false) Map<String, Object> facts) {
        SecurityStrategyService service = strategyProvider.getIfAvailable();
        if (service == null) {
            return ResponseEntity.status(503).body(error("策略决策服务未装配"));
        }
        Object splitKey = facts == null ? null : facts.get("splitKey");
        try {
            StrategyDecisionView view = service.evaluate(scene, facts, splitKey);
            Map<String, Object> body = ok(view.toView());
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException | IllegalStateException e) {
            return ResponseEntity.badRequest().body(error(e.getMessage()));
        }
    }

    /**
     * 清掉候选策略（保留当前）。
     *
     * @param scene 场景码
     * @return 状态
     */
    @DeleteMapping("/{scene}/candidate")
    public ResponseEntity<Map<String, Object>> clearCandidate(@PathVariable String scene) {
        SecurityStrategyService service = strategyProvider.getIfAvailable();
        if (service == null) {
            return ResponseEntity.status(503).body(error("策略决策服务未装配"));
        }
        return ResponseEntity.ok(ok(service.clearCandidate(scene)));
    }

    private static SecurityPolicy copyOf(SecurityPolicy base) {
        SecurityPolicy copy = new SecurityPolicy(base.getPolicyId(), base.getScene());
        copy.setStages(base.getStages());
        copy.setWatermarkType(base.getWatermarkType());
        copy.setBlockThreshold(base.getBlockThreshold());
        copy.setMaskPolicySetId(base.getMaskPolicySetId());
        copy.setEnabled(base.isEnabled());
        copy.setRemark(base.getRemark());
        return copy;
    }

    private static Map<String, Object> ok(Map<String, Object> view) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.putAll(view);
        return body;
    }

    private static Map<String, Object> error(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", message);
        return body;
    }

    private static int toInt(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        return Integer.parseInt(String.valueOf(value).trim());
    }
}
