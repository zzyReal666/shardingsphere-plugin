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

import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.algorithm.core.exception.AlgorithmInitializationException;
import org.apache.shardingsphere.infra.spi.type.typed.TypedSPILoader;
import org.junit.jupiter.api.Test;

import java.util.Properties;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class SM4CbcHmacEncryptAlgorithmTest {
    
    /**
     * Envelope produced by the data migration side (com.spms.dbhsm.encryptProcess.algorithm.encrypt.SM4_CBC_HMAC)
     * with key 000102030405060708090a0b0c0d0e0f and iv a0a1a2a3a4a5a6a7a8a9aaabacadaeaf, must stay decryptable here.
     */
    private static final String CROSS_SIDE_ENVELOPE = "{\"alg\":\"SGD_SM4_CBC_HMAC\",\"iv\":\"oKGio6SlpqeoqaqrrK2urw==\","
            + "\"cipher\":\"zZuNd6sOK5G0E4S7UEtgTQB1rUHT5pg6IXFzOv4fZt4=\","
            + "\"hmac\":\"9b97e861509abe599f00d28238e9d469d11dc0ee98204ba85838b43b9b814150\"}";
    
    private static final String CROSS_SIDE_PLAIN = "hello \u4e24\u8fb9\u5bf9\u8d77\u6765 12345";
    
    @Test
    void assertInitWithoutKey() {
        Properties props = new Properties();
        assertThrows(AlgorithmInitializationException.class, () -> TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", props));
    }
    
    @Test
    void assertEncryptWithNullValue() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        assertNull(algorithm.encrypt(null, mock(AlgorithmSQLContext.class)));
    }
    
    @Test
    void assertEncryptAndDecrypt() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        String cipherValue = String.valueOf(algorithm.encrypt("test", mock(AlgorithmSQLContext.class)));
        assertThat(algorithm.decrypt(cipherValue, mock(AlgorithmSQLContext.class)), is("test"));
    }
    
    @Test
    void assertEncryptTwiceWithDifferentResult() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        String first = String.valueOf(algorithm.encrypt("same plaintext", mock(AlgorithmSQLContext.class)));
        String second = String.valueOf(algorithm.encrypt("same plaintext", mock(AlgorithmSQLContext.class)));
        assertNotEquals(first, second);
        assertThat(algorithm.decrypt(first, mock(AlgorithmSQLContext.class)), is("same plaintext"));
        assertThat(algorithm.decrypt(second, mock(AlgorithmSQLContext.class)), is("same plaintext"));
    }
    
    @Test
    void assertEnvelopeContainsRequiredFields() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        String cipherValue = String.valueOf(algorithm.encrypt("abc", mock(AlgorithmSQLContext.class)));
        assertTrue(cipherValue.startsWith("{\"alg\":\"SGD_SM4_CBC_HMAC\",\"iv\":\""));
        assertTrue(cipherValue.contains("\"cipher\":\""));
        assertTrue(cipherValue.contains("\"hmac\":\""));
        assertTrue(cipherValue.endsWith("\"}"));
    }
    
    @Test
    void assertDecryptCipherValueFromDataMigration() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        assertThat(algorithm.decrypt(CROSS_SIDE_ENVELOPE, mock(AlgorithmSQLContext.class)), is(CROSS_SIDE_PLAIN));
    }
    
    @Test
    void assertDecryptNonEnvelopeValue() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        assertThrows(IllegalStateException.class, () -> algorithm.decrypt("zZuNd6sOK5G0E4S7UEtgTQB1rUHT5pg6IXFzOv4fZt4=", mock(AlgorithmSQLContext.class)));
    }
    
    @Test
    void assertDecryptTamperedValue() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        String tampered = CROSS_SIDE_ENVELOPE.replace("\"cipher\":\"zZuN", "\"cipher\":\"aZuN");
        assertThrows(IllegalStateException.class, () -> algorithm.decrypt(tampered, mock(AlgorithmSQLContext.class)));
    }
    
    @Test
    void assertDecryptWithoutHmac() {
        EncryptAlgorithm algorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SGD_SM4_CBC_HMAC", createProperties());
        String withoutHmac = CROSS_SIDE_ENVELOPE.replace("\"hmac\":\"9b97e861509abe599f00d28238e9d469d11dc0ee98204ba85838b43b9b814150\"", "\"hmac\":\"\"");
        assertThat(algorithm.decrypt(withoutHmac, mock(AlgorithmSQLContext.class)), is(CROSS_SIDE_PLAIN));
    }
    
    private Properties createProperties() {
        Properties result = new Properties();
        result.put("sm4-key", "000102030405060708090a0b0c0d0e0f");
        return result;
    }
}
