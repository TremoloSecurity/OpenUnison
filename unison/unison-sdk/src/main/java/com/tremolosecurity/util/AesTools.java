/*
 * Copyright 2026 Tremolo Security, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.tremolosecurity.util;

import com.tremolosecurity.json.Token;
import com.tremolosecurity.provisioning.util.EncryptedMessage;
import com.tremolosecurity.server.GlobalEntries;
import org.apache.log4j.Logger;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Base64;

public class AesTools {
    static Logger logger = Logger.getLogger(AesTools.class.getName());

    public static Token encryptToToken(byte[] source,SecretKey encryptionKey) throws NoSuchPaddingException, NoSuchAlgorithmException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");;
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);

        byte[] encJson = cipher.doFinal(source);
        String base64d = new String(org.bouncycastle.util.encoders.Base64.encode(encJson));

        Token token = new Token();
        token.setEncryptedRequest(base64d);
        token.setIv(new String(org.bouncycastle.util.encoders.Base64.encode(cipher.getIV())));
        return token;
    }

    public static Token encryptToToken(byte[] source,String keyName) throws NoSuchPaddingException, NoSuchAlgorithmException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        SecretKey encryptionKey = GlobalEntries.getGlobalEntries().getConfigManager().getSecretKey(keyName);
        if (encryptionKey == null) {
            logger.warn(String.format("Key %s not found", keyName));
            return null;
        }

        return encryptToToken(source,encryptionKey);
    }

    public static byte[] decryptFromToken(Token token,SecretKey decryptionKey,boolean allowLegacy) throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = Base64.getDecoder().decode(token.getIv());
        byte[] encryptedBytes = Base64.getDecoder().decode(token.getEncryptedRequest());


        AlgorithmParameterSpec spec = new GCMParameterSpec(128,iv);
        try {
            cipher.init(Cipher.DECRYPT_MODE, decryptionKey,spec);
            return cipher.doFinal(encryptedBytes);
        } catch (InvalidAlgorithmParameterException | InvalidKeyException | IllegalBlockSizeException |
                 BadPaddingException e) {
            if (allowLegacy) {
                logger.warn(String.format("Decryption failed: %s, attempting legacy decryption", e.getMessage()),e);
                cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
                spec = new IvParameterSpec(iv);
                cipher.init(Cipher.DECRYPT_MODE, decryptionKey,spec);

                return cipher.doFinal(encryptedBytes);
            } else {
                throw e;
            }
        }
    }

    public static byte[] decryptFromToken(Token token,String keyName,boolean allowLegacy) throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        SecretKey encryptionKey = GlobalEntries.getGlobalEntries().getConfigManager().getSecretKey(keyName);
        if (encryptionKey == null) {
            logger.warn(String.format("Key %s not found", keyName));
            return null;
        }
        return decryptFromToken(token,encryptionKey,allowLegacy);
    }








    public static EncryptedMessage encryptToEM(byte[] source, SecretKey encryptionKey) throws NoSuchPaddingException, NoSuchAlgorithmException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");;
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);

        byte[] encJson = cipher.doFinal(source);



        EncryptedMessage message = new EncryptedMessage();
        message.setMsg(encJson);
        message.setIv(cipher.getIV());

        return message;
    }

    public static EncryptedMessage encryptToEM(byte[] source,String keyName) throws NoSuchPaddingException, NoSuchAlgorithmException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        SecretKey encryptionKey = GlobalEntries.getGlobalEntries().getConfigManager().getSecretKey(keyName);
        if (encryptionKey == null) {
            logger.warn(String.format("Key %s not found", keyName));
            return null;
        }

        return encryptToEM(source,encryptionKey);
    }

    public static byte[] decryptFromEM(EncryptedMessage message,SecretKey decryptionKey,boolean allowLegacy) throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = message.getIv();
        byte[] encryptedBytes = message.getMsg();


        AlgorithmParameterSpec spec = new GCMParameterSpec(128,iv);
        try {
            cipher.init(Cipher.DECRYPT_MODE, decryptionKey,spec);
            return cipher.doFinal(encryptedBytes);
        } catch (InvalidAlgorithmParameterException | InvalidKeyException | IllegalBlockSizeException |
                 BadPaddingException e) {
            if (allowLegacy) {
                logger.warn(String.format("Decryption failed: %s, attempting legacy decryption", e.getMessage()),e);
                cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
                spec = new IvParameterSpec(iv);
                cipher.init(Cipher.DECRYPT_MODE, decryptionKey,spec);

                return cipher.doFinal(encryptedBytes);
            } else {
                throw e;
            }
        }
    }

    public static byte[] decryptFromEM(EncryptedMessage message,String keyName,boolean allowLegacy) throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, IllegalBlockSizeException, BadPaddingException, InvalidKeyException {
        SecretKey encryptionKey = GlobalEntries.getGlobalEntries().getConfigManager().getSecretKey(keyName);
        if (encryptionKey == null) {
            logger.warn(String.format("Key %s not found", keyName));
            return null;
        }
        return decryptFromEM(message,encryptionKey,allowLegacy);
    }
}
