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

import lombok.EqualsAndHashCode;
import lombok.Getter;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.codec.binary.Hex;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithmMetaData;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.algorithm.core.exception.AlgorithmInitializationException;
import org.apache.shardingsphere.infra.exception.core.ShardingSpherePreconditions;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SM4 CBC + HMAC-SM3 encrypt algorithm with a random IV per encryption.
 *
 * <p>The cipher value is a self-describing JSON envelope whose layout must stay byte-compatible
 * with the data-migration side ({@code com.spms.dbhsm.encryptProcess.algorithm.encrypt.SM4_CBC_HMAC}):
 * <pre>
 * {"alg":"SGD_SM4_CBC_HMAC","iv":"&lt;Base64&gt;","cipher":"&lt;Base64&gt;","hmac":"&lt;hex&gt;"}
 * </pre>
 *
 * <ul>
 *   <li>alg: algorithm identifier</li>
 *   <li>iv: 16 random bytes, Base64 (standard alphabet, padded)</li>
 *   <li>cipher: SM4/CBC/PKCS5Padding cipher text, Base64</li>
 *   <li>hmac: HMAC-SM3 over {@code alg + "|" + iv + "|" + cipher}, lower case hex</li>
 * </ul>
 *
 * <p>MAC key: {@code mac-key} property when configured (Base64 or hex), otherwise derived as
 * {@code SM3(key || "|HMAC-SM3-KEY")}.
 */
@EqualsAndHashCode
public final class SM4CbcHmacEncryptAlgorithm implements EncryptAlgorithm {
    
    private static final String ALGORITHM_IDENTIFIER = "SGD_SM4_CBC_HMAC";
    
    private static final String SM4_KEY = "sm4-key";
    
    private static final String KEY_DATA = "keyData";
    
    private static final String KEY_DATA_KEBAB = "key-data";
    
    private static final String MAC_KEY = "mac-key";
    
    private static final String MAC_KEY_CAMEL = "macKey";
    
    private static final String MAC_KEY_LABEL = "|HMAC-SM3-KEY";
    
    private static final String JSON_ALG = "alg";
    
    private static final String JSON_IV = "iv";
    
    private static final String JSON_CIPHER = "cipher";
    
    private static final String JSON_HMAC = "hmac";
    
    private static final String SM4_TRANSFORMATION = "SM4/CBC/PKCS5Padding";
    
    private static final int KEY_LENGTH = 16;
    
    private static final int IV_LENGTH = 16;
    
    private static final Pattern ENVELOPE_FIELD_PATTERN = Pattern.compile("\"(alg|iv|cipher|hmac)\"\\s*:\\s*\"([^\"]*)\"");
    
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    
    static {
        if (null == Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }
    
    private byte[] sm4Key;
    
    private byte[] macKey;
    
    @Getter
    private EncryptAlgorithmMetaData metaData;
    
    @Override
    public void init(final Properties props) {
        sm4Key = createSm4Key(props);
        macKey = createMacKey(props, sm4Key);
        metaData = new EncryptAlgorithmMetaData(true, false, false);
    }
    
    private byte[] createSm4Key(final Properties props) {
        String key = null == props ? null : props.getProperty(KEY_DATA);
        if (isBlank(key)) {
            key = null == props ? null : props.getProperty(KEY_DATA_KEBAB);
        }
        if (isBlank(key)) {
            String hexKey = null == props ? null : props.getProperty(SM4_KEY);
            ShardingSpherePreconditions.checkState(!isBlank(hexKey), () -> new AlgorithmInitializationException(this, "Key can not be null, use " + SM4_KEY + " or " + KEY_DATA));
            byte[] result = fromHexString(hexKey);
            ShardingSpherePreconditions.checkState(KEY_LENGTH == result.length, () -> new AlgorithmInitializationException(this, "Key length must be " + KEY_LENGTH + " bytes long"));
            return result;
        }
        byte[] result = Base64.decodeBase64(key);
        ShardingSpherePreconditions.checkState(KEY_LENGTH == result.length, () -> new AlgorithmInitializationException(this, "Key length must be " + KEY_LENGTH + " bytes long"));
        return result;
    }
    
    private byte[] createMacKey(final Properties props, final byte[] key) {
        String configured = null == props ? null : props.getProperty(MAC_KEY);
        if (isBlank(configured)) {
            configured = null == props ? null : props.getProperty(MAC_KEY_CAMEL);
        }
        if (!isBlank(configured)) {
            byte[] result = fromBase64OrHex(configured);
            ShardingSpherePreconditions.checkState(null != result && 0 < result.length, () -> new AlgorithmInitializationException(this, "Mac key format is invalid"));
            return result;
        }
        return sm3(concat(key, MAC_KEY_LABEL.getBytes(StandardCharsets.UTF_8)));
    }
    
    @Override
    public Object encrypt(final Object plainValue, final AlgorithmSQLContext encryptContext) {
        if (null == plainValue) {
            return null;
        }
        if (String.valueOf(plainValue).isEmpty()) {
            return "";
        }
        byte[] iv = new byte[IV_LENGTH];
        SECURE_RANDOM.nextBytes(iv);
        byte[] cipher = handle(String.valueOf(plainValue).getBytes(StandardCharsets.UTF_8), iv, Cipher.ENCRYPT_MODE);
        String ivBase64 = Base64.encodeBase64String(iv);
        String cipherBase64 = Base64.encodeBase64String(cipher);
        return buildEnvelope(ivBase64, cipherBase64, createHmac(ivBase64, cipherBase64));
    }
    
    @Override
    public Object decrypt(final Object cipherValue, final AlgorithmSQLContext encryptContext) {
        if (null == cipherValue) {
            return null;
        }
        String value = String.valueOf(cipherValue);
        if (value.isEmpty()) {
            return "";
        }
        Map<String, String> envelope = parseEnvelope(value);
        ShardingSpherePreconditions.checkState(null != envelope, () -> new IllegalStateException("Cipher value is not a " + ALGORITHM_IDENTIFIER + " envelope"));
        byte[] iv = Base64.decodeBase64(envelope.get(JSON_IV));
        byte[] cipher = Base64.decodeBase64(envelope.get(JSON_CIPHER));
        ShardingSpherePreconditions.checkState(IV_LENGTH == iv.length && 0 < cipher.length, () -> new IllegalStateException("IV or cipher in envelope is invalid"));
        verifyHmac(envelope);
        return new String(handle(cipher, iv, Cipher.DECRYPT_MODE), StandardCharsets.UTF_8);
    }
    
    private byte[] handle(final byte[] input, final byte[] iv, final int mode) {
        try {
            Cipher result = Cipher.getInstance(SM4_TRANSFORMATION, BouncyCastleProvider.PROVIDER_NAME);
            result.init(mode, new SecretKeySpec(sm4Key, "SM4"), new IvParameterSpec(iv));
            return result.doFinal(input);
        } catch (final GeneralSecurityException ex) {
            throw new IllegalStateException("SM4 handle failure", ex);
        }
    }
    
    private String createHmac(final String ivBase64, final String cipherBase64) {
        HMac mac = new HMac(new SM3Digest());
        mac.init(new KeyParameter(macKey));
        byte[] message = (ALGORITHM_IDENTIFIER + "|" + ivBase64 + "|" + cipherBase64).getBytes(StandardCharsets.UTF_8);
        mac.update(message, 0, message.length);
        byte[] result = new byte[mac.getMacSize()];
        mac.doFinal(result, 0);
        return Hex.encodeHexString(result);
    }
    
    private void verifyHmac(final Map<String, String> envelope) {
        String expected = envelope.get(JSON_HMAC);
        if (isBlank(expected)) {
            return;
        }
        String actual = createHmac(envelope.get(JSON_IV), envelope.get(JSON_CIPHER));
        // HMAC verification failure means the value was tampered with, fail closed instead of returning wrong plain data.
        ShardingSpherePreconditions.checkState(MessageDigest.isEqual(actual.getBytes(StandardCharsets.US_ASCII),
                expected.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII)),
                () -> new IllegalStateException("HMAC verification failed, the cipher value may be tampered"));
    }
    
    private String buildEnvelope(final String ivBase64, final String cipherBase64, final String hmac) {
        return "{\"" + JSON_ALG + "\":\"" + ALGORITHM_IDENTIFIER + "\","
                + "\"" + JSON_IV + "\":\"" + ivBase64 + "\","
                + "\"" + JSON_CIPHER + "\":\"" + cipherBase64 + "\","
                + "\"" + JSON_HMAC + "\":\"" + hmac + "\"}";
    }
    
    private Map<String, String> parseEnvelope(final String value) {
        String trimmed = value.trim();
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
            return null;
        }
        Map<String, String> result = new HashMap<>(4, 1F);
        Matcher matcher = ENVELOPE_FIELD_PATTERN.matcher(trimmed);
        while (matcher.find()) {
            result.put(matcher.group(1), matcher.group(2));
        }
        String alg = result.get(JSON_ALG);
        if (null == alg || !ALGORITHM_IDENTIFIER.equalsIgnoreCase(alg.trim())) {
            return null;
        }
        if (isBlank(result.get(JSON_IV)) || isBlank(result.get(JSON_CIPHER))) {
            return null;
        }
        return result;
    }
    
    private byte[] sm3(final byte[] input) {
        SM3Digest digest = new SM3Digest();
        digest.update(input, 0, input.length);
        byte[] result = new byte[digest.getDigestSize()];
        digest.doFinal(result, 0);
        return result;
    }
    
    private byte[] concat(final byte[] left, final byte[] right) {
        byte[] result = new byte[left.length + right.length];
        System.arraycopy(left, 0, result, 0, left.length);
        System.arraycopy(right, 0, result, left.length, right.length);
        return result;
    }
    
    private byte[] fromBase64OrHex(final String value) {
        String trimmed = value.trim();
        if (isHexLike(trimmed)) {
            byte[] hex = fromHexString(trimmed);
            if (null != hex) {
                return hex;
            }
        }
        byte[] result = Base64.decodeBase64(trimmed);
        if (null != result && 0 < result.length) {
            return result;
        }
        return fromHexString(trimmed);
    }
    
    private boolean isHexLike(final String value) {
        if (null == value || 32 > value.length() || 0 != value.length() % 2) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (0 > Character.digit(value.charAt(i), 16)) {
                return false;
            }
        }
        return true;
    }
    
    private byte[] fromHexString(final String value) {
        try {
            return Hex.decodeHex(value.trim());
        } catch (final DecoderException ex) {
            return null;
        }
    }
    
    private boolean isBlank(final String value) {
        return null == value || value.isEmpty();
    }
    
    @Override
    public Collection<Object> getTypeAliases() {
        return Arrays.<Object>asList(ALGORITHM_IDENTIFIER, "SM4_CBC_HMAC", "SM4-HMAC", "SM4_HMAC");
    }
    
    @Override
    public String getType() {
        return ALGORITHM_IDENTIFIER;
    }
}
