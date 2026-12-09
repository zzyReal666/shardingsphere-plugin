/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.shardingsphere.encrypt.sm.algorithm.standard;

import org.apache.shardingsphere.encrypt.api.config.EncryptRuleConfiguration;
import org.apache.shardingsphere.encrypt.api.config.rule.EncryptColumnItemRuleConfiguration;
import org.apache.shardingsphere.encrypt.api.config.rule.EncryptColumnRuleConfiguration;
import org.apache.shardingsphere.encrypt.api.config.rule.EncryptTableRuleConfiguration;
import org.apache.shardingsphere.encrypt.rule.EncryptRule;
import org.apache.shardingsphere.encrypt.rule.EncryptTable;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.infra.algorithm.core.config.AlgorithmConfiguration;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Properties;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the algorithm can be loaded by the real ShardingSphere rule pipeline, not only by SPI loader directly.
 *
 * <p>The whole point is that a yaml configuration like
 * <pre>
 * encryptors:
 *   t_user_name_encryptor:
 *     type: SGD_SM4_CBC_HMAC
 *     props:
 *       keyData: AAECAwQFBgcICQoLDA0ODw==
 * </pre>
 * gets instantiated by {@code EncryptRule} when proxy/driver starts up.
 */
class SM4CbcHmacEncryptAlgorithmEncryptRuleTest {
    
    private static final String CROSS_SIDE_ENVELOPE = "{\"alg\":\"SGD_SM4_CBC_HMAC\",\"iv\":\"oKGio6SlpqeoqaqrrK2urw==\","
            + "\"cipher\":\"zZuNd6sOK5G0E4S7UEtgTQB1rUHT5pg6IXFzOv4fZt4=\","
            + "\"hmac\":\"9b97e861509abe599f00d28238e9d469d11dc0ee98204ba85838b43b9b814150\"}";
    
    @Test
    void assertLoadByEncryptRule() {
        EncryptAlgorithm encryptor = createEncryptorByRule();
        assertThat(encryptor.getClass(), is(SM4CbcHmacEncryptAlgorithm.class));
        assertThat(encryptor.getType(), is("SGD_SM4_CBC_HMAC"));
        assertTrue(encryptor.getMetaData().isSupportDecrypt());
    }
    
    @Test
    void assertEncryptAndDecryptByEncryptRule() {
        EncryptAlgorithm encryptor = createEncryptorByRule();
        String cipherValue = String.valueOf(encryptor.encrypt("alice", null));
        assertThat(encryptor.decrypt(cipherValue, null), is("alice"));
        String secondCipherValue = String.valueOf(encryptor.encrypt("alice", null));
        assertThat(encryptor.decrypt(secondCipherValue, null), is("alice"));
        assertNotEquals(cipherValue, secondCipherValue);
    }
    
    @Test
    void assertDecryptCipherValueFromDataMigrationByEncryptRule() {
        assertThat(createEncryptorByRule().decrypt(CROSS_SIDE_ENVELOPE, null), is("hello \u4e24\u8fb9\u5bf9\u8d77\u6765 12345"));
    }
    
    private EncryptAlgorithm createEncryptorByRule() {
        Properties props = new Properties();
        props.put("keyData", "AAECAwQFBgcICQoLDA0ODw==");
        props.put("computingResource", "soft");
        AlgorithmConfiguration algorithmConfig = new AlgorithmConfiguration("SGD_SM4_CBC_HMAC", props);
        EncryptColumnRuleConfiguration columnConfig = new EncryptColumnRuleConfiguration(
                "name", new EncryptColumnItemRuleConfiguration("name", "t_user_name_encryptor"));
        EncryptTableRuleConfiguration tableConfig = new EncryptTableRuleConfiguration("t_user", Collections.singleton(columnConfig));
        EncryptRuleConfiguration ruleConfig = new EncryptRuleConfiguration(
                Collections.singleton(tableConfig), Collections.singletonMap("t_user_name_encryptor", algorithmConfig));
        EncryptTable table = new EncryptRule("logic_db", ruleConfig).getEncryptTable("t_user");
        return table.findEncryptor("name").orElseThrow(() -> new AssertionError("encryptor not loaded from EncryptRule"));
    }
}
