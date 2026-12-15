package com.zifang.z.security.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import javax.sql.DataSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 策略决策端（z-util-strategy）与数据计算端（z-etl）验收（真起 Spring 上下文）。
 *
 * @author zifang
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "z.base.db.security.url=jdbc:h2:mem:zsec_strategy_e2e;MODE=MySQL;DB_CLOSE_DELAY=-1",
                "z.base.db.security.username=sa",
                "z.base.db.security.password="
        })
class SecurityStrategyApiE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Autowired
    private DataSource dataSourceSecurity;

    @BeforeEach
    void applySchema() throws Exception {
        SecurityTestSchema.apply(dataSourceSecurity);
    }

    @Test
    @DisplayName("install → evaluate：L3 阈值场景 L3 命中拦截、L2 命中脱敏，响应带轨迹")
    void installAndEvaluate() throws Exception {
        ResponseEntity<String> install = post("/z-team/api/biz/security/strategy/install/CONTRACT_EXPORT", null);
        assertTrue(install.getStatusCode().is2xxSuccessful(), "install 状态码：" + install.getStatusCode());
        JsonNode installNode = MAPPER.readTree(install.getBody());
        assertTrue(installNode.get("ok").asBoolean());
        assertTrue(installNode.get("installed").asBoolean());
        assertTrue(installNode.get("currentVersion").asText().startsWith("v"));

        ResponseEntity<String> blocked = post("/z-team/api/biz/security/strategy/evaluate/CONTRACT_EXPORT",
                "{\"maxLevelRank\":3,\"hitCount\":1,\"splitKey\":\"op-1\"}");
        assertTrue(blocked.getStatusCode().is2xxSuccessful());
        JsonNode b = MAPPER.readTree(blocked.getBody());
        assertTrue(b.get("ok").asBoolean());
        assertEquals("REJECT", b.get("outcome").asText());
        assertEquals("BLOCK", b.get("action").asText());
        assertTrue(b.get("trace").size() > 0, "必须带可解释轨迹");

        ResponseEntity<String> masked = post("/z-team/api/biz/security/strategy/evaluate/CONTRACT_EXPORT",
                "{\"maxLevelRank\":2,\"hitCount\":1}");
        JsonNode m = MAPPER.readTree(masked.getBody());
        assertEquals("MASK", m.get("action").asText());
        assertEquals("REVIEW", m.get("outcome").asText());

        ResponseEntity<String> state = rest.getForEntity(
                "/z-team/api/biz/security/strategy/CONTRACT_EXPORT", String.class);
        assertTrue(state.getStatusCode().is2xxSuccessful());
        assertTrue(MAPPER.readTree(state.getBody()).get("installed").asBoolean());
    }

    @Test
    @DisplayName("promote trial → 候选只进影子；promote 灰度 100% → 候选生效；DELETE 清候选")
    void promoteTrialAndCanary() throws Exception {
        post("/z-team/api/biz/security/strategy/install/CONTRACT_EXPORT", null);

        ResponseEntity<String> trial = post("/z-team/api/biz/security/strategy/promote/CONTRACT_EXPORT",
                "{\"blockThreshold\":\"L4\",\"trial\":true,\"version\":\"v-trial\"}");
        assertTrue(trial.getStatusCode().is2xxSuccessful(), trial.getBody());
        JsonNode t = MAPPER.readTree(trial.getBody());
        assertEquals("TRIAL", t.get("candidateMode").asText());

        ResponseEntity<String> eval = post("/z-team/api/biz/security/strategy/evaluate/CONTRACT_EXPORT",
                "{\"maxLevelRank\":3,\"hitCount\":1}");
        JsonNode e = MAPPER.readTree(eval.getBody());
        assertEquals("REJECT", e.get("outcome").asText(), "当前策略仍生效");
        assertEquals("REVIEW", e.get("shadowOutcome").asText(), "候选结论进影子");
        assertTrue(e.get("shadowDiffers").asBoolean());

        ResponseEntity<String> canary = post("/z-team/api/biz/security/strategy/promote/CONTRACT_EXPORT",
                "{\"blockThreshold\":\"L4\",\"trial\":false,\"percent\":100,\"hashKey\":\"operatorId\",\"version\":\"v-gray\"}");
        assertTrue(canary.getStatusCode().is2xxSuccessful(), canary.getBody());
        JsonNode gray = MAPPER.readTree(post("/z-team/api/biz/security/strategy/evaluate/CONTRACT_EXPORT",
                "{\"maxLevelRank\":3,\"hitCount\":1,\"splitKey\":\"op-1\"}").getBody());
        assertEquals("REVIEW", gray.get("outcome").asText());
        assertEquals("v-gray", gray.get("appliedVersion").asText());
        assertTrue(gray.get("hitGray").asBoolean());

        rest.delete("/z-team/api/biz/security/strategy/CONTRACT_EXPORT/candidate");
        JsonNode back = MAPPER.readTree(post("/z-team/api/biz/security/strategy/evaluate/CONTRACT_EXPORT",
                "{\"maxLevelRank\":3,\"hitCount\":1}").getBody());
        assertEquals("REJECT", back.get("outcome").asText());
    }

    @Test
    @DisplayName("错误路径：未安装场景评估 ⇒ 400；promote 非法 percent ⇒ 400；未安装晋级 ⇒ 400")
    void errorPaths() throws Exception {
        ResponseEntity<String> noInstall = post("/z-team/api/biz/security/strategy/evaluate/NO_SUCH_SCENE",
                "{\"maxLevelRank\":3,\"hitCount\":1}");
        assertEquals(400, noInstall.getStatusCode().value());
        assertTrue(MAPPER.readTree(noInstall.getBody()).get("error").asText().contains("未安装"));

        ResponseEntity<String> badPromote = post("/z-team/api/biz/security/strategy/promote/CONTRACT_EXPORT",
                "{\"trial\":false,\"percent\":150}");
        assertEquals(400, badPromote.getStatusCode().value());
    }

    @Test
    @DisplayName("数据计算端：事件按场景×级别汇总")
    void insightSummary() throws Exception {
        String body = "{\"events\":["
                + "{\"scene\":\"CONTRACT_EXPORT\",\"level\":\"L3\",\"status\":\"BLOCKED\"},"
                + "{\"scene\":\"CONTRACT_EXPORT\",\"level\":\"L3\",\"status\":\"BLOCKED\"},"
                + "{\"scene\":\"CONTRACT_EXPORT\",\"level\":\"L2\",\"status\":\"MASKED\"}"
                + "]}";
        ResponseEntity<String> r = post("/z-team/api/biz/security/insights/summary", body);
        assertTrue(r.getStatusCode().is2xxSuccessful(), r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(3, node.get("events").asInt());
        assertEquals(2, node.get("blocked").asInt());
        assertEquals(1, node.get("masked").asInt());
        assertEquals(2, node.get("rows").size());
        assertEquals("L3", node.get("rows").get(0).get("levelCode").asText());
    }

    @Test
    @DisplayName("数据计算端错误路径：events 不是数组 ⇒ 400")
    void insightBadRequest() throws Exception {
        ResponseEntity<String> r = post("/z-team/api/biz/security/insights/summary", "{\"events\":\"oops\"}");
        assertEquals(400, r.getStatusCode().value());
        assertTrue(MAPPER.readTree(r.getBody()).get("error").asText().contains("events"));
    }

    private ResponseEntity<String> post(String path, String json) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<String> entity = new HttpEntity<>(json == null ? "{}" : json, headers);
        return rest.exchange(path, HttpMethod.POST, entity, String.class);
    }
}
