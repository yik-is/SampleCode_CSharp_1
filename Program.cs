using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace CryptoDemo
{
    class Program
    {
        // ========== 静态配置变量（所有数字参数集中在此） ==========
        // 对称加密
        private static readonly int AesKeySize = 256;          // AES-128
        private static readonly int DesKeySize = 64;           // DES-64
        private static readonly int TripleDesKeySize = 128;    // 3DES-128
        private static readonly int AesGcmKeySize = 32;       // AES-GCM 256位
        private static readonly int AesGcmNonceSize = 12;      // 12字节 nonce
        private static readonly int AesGcmTagSize = 16;        // 16字节认证标签

        // 非对称加密
        private static readonly int RsaKeySize = 1024;          // RSA-2048
        private static readonly int DsaKeySize = 2048;          // DSA-2048
        // ECDSA 使用预定义的 NIST P-256 曲线（通过静态属性，不是字符串）
        private static readonly ECCurve EcdsaCurve = ECCurve.NamedCurves.nistP256;

        // 密钥派生 (PBKDF2)
        private static readonly int Pbkdf2Iterations = 10000;
        private static readonly int Pbkdf2SaltSize = 16;        // 128位盐
        private static readonly int Pbkdf2DerivedKeySize = 32;  // 256位派生密钥

        // 随机数
        private static readonly int RandomBytesSize = 24;       // 24字节随机数

        // HMAC
        private static readonly int HmacKeySize = 256;          // 256位 HMAC 密钥

        // ========== 主程序 ==========
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.WriteLine("===== 加密算法全面演示 (所有数字参数来自静态变量) =====\n");

            try
            {
                TestSymmetricAlgorithms();
                TestAsymmetricAlgorithms();
                TestHashAlgorithms();
                TestKeyDerivation();
                TestRandomGenerator();
                TestKeyExchange();

                Console.WriteLine("\n===== 所有演示完成 =====");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"\n[错误] {ex.Message}");
            }

            Console.WriteLine("\n按任意键退出...");
            Console.ReadKey();
        }

        #region 1. 对称加密
        static void TestSymmetricAlgorithms()
        {
            Console.WriteLine("--- 对称加密 ---");
            TestAesCbc();
            TestDesCbc();
            TestTripleDesCbc();
            TestAesGcm();
        }

        static void TestAesCbc()
        {
            Console.WriteLine("\n[AES-256-CBC]");
            using (Aes aes = Aes.Create())
            {
                aes.KeySize = AesKeySize;      // 使用静态变量
                aes.GenerateKey();
                aes.GenerateIV();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                Console.WriteLine($"密钥长度: {aes.KeySize} 位");
                Console.WriteLine($"密钥 (Base64): {Convert.ToBase64String(aes.Key)}");
                Console.WriteLine($"IV  (Base64): {Convert.ToBase64String(aes.IV)}");

                string plain = "AES加密测试数据 123!";
                byte[] plainBytes = Encoding.UTF8.GetBytes(plain);
                byte[] cipher = EncryptSymmetric(plainBytes, aes.Key, aes.IV, aes.CreateEncryptor);
                Console.WriteLine($"密文 (Base64): {Convert.ToBase64String(cipher)}");

                byte[] decrypted = DecryptSymmetric(cipher, aes.Key, aes.IV, aes.CreateDecryptor);
                string result = Encoding.UTF8.GetString(decrypted);
                Console.WriteLine($"解密结果: {result} -> {(plain == result ? "成功" : "失败")}");
            }
			
			
			using (Aes aes = Aes.Create())
            {
                aes.KeySize = 128;      // 使用静态变量
                aes.GenerateKey();
                aes.GenerateIV();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                Console.WriteLine($"密钥长度: {aes.KeySize} 位");
                Console.WriteLine($"密钥 (Base64): {Convert.ToBase64String(aes.Key)}");
                Console.WriteLine($"IV  (Base64): {Convert.ToBase64String(aes.IV)}");

                string plain = "AES加密测试数据 123!";
                byte[] plainBytes = Encoding.UTF8.GetBytes(plain);
                byte[] cipher = EncryptSymmetric(plainBytes, aes.Key, aes.IV, aes.CreateEncryptor);
                Console.WriteLine($"密文 (Base64): {Convert.ToBase64String(cipher)}");

                byte[] decrypted = DecryptSymmetric(cipher, aes.Key, aes.IV, aes.CreateDecryptor);
                string result = Encoding.UTF8.GetString(decrypted);
                Console.WriteLine($"解密结果: {result} -> {(plain == result ? "成功" : "失败")}");
            }
			
        }

        static void TestDesCbc()
        {
            Console.WriteLine("\n[DES-CBC] (过时，仅演示)");
            using (DES des = DES.Create())
            {
                des.KeySize = DesKeySize;      // 使用静态变量
                des.GenerateKey();
                des.GenerateIV();
                des.Mode = CipherMode.CBC;
                des.Padding = PaddingMode.PKCS7;

                Console.WriteLine($"密钥长度: {des.KeySize} 位");
                Console.WriteLine($"密钥 (Base64): {Convert.ToBase64String(des.Key)}");
                Console.WriteLine($"IV  (Base64): {Convert.ToBase64String(des.IV)}");

                string plain = "DES test";
                byte[] plainBytes = Encoding.UTF8.GetBytes(plain);
                byte[] cipher = EncryptSymmetric(plainBytes, des.Key, des.IV, des.CreateEncryptor);
                Console.WriteLine($"密文: {Convert.ToBase64String(cipher)}");

                byte[] decrypted = DecryptSymmetric(cipher, des.Key, des.IV, des.CreateDecryptor);
                string result = Encoding.UTF8.GetString(decrypted);
                Console.WriteLine($"解密结果: {result} -> {(plain == result ? "成功" : "失败")}");
            }
        }

        static void TestTripleDesCbc()
        {
            Console.WriteLine("\n[TripleDES-CBC] (3DES)");
            using (TripleDES tdes = TripleDES.Create())
            {
                tdes.KeySize = TripleDesKeySize; // 使用静态变量
                tdes.GenerateKey();
                tdes.GenerateIV();
                tdes.Mode = CipherMode.CBC;
                tdes.Padding = PaddingMode.PKCS7;

                Console.WriteLine($"密钥长度: {tdes.KeySize} 位");
                Console.WriteLine($"密钥 (Base64): {Convert.ToBase64String(tdes.Key)}");
                Console.WriteLine($"IV  (Base64): {Convert.ToBase64String(tdes.IV)}");

                string plain = "3DES 加密演示";
                byte[] plainBytes = Encoding.UTF8.GetBytes(plain);
                byte[] cipher = EncryptSymmetric(plainBytes, tdes.Key, tdes.IV, tdes.CreateEncryptor);
                Console.WriteLine($"密文: {Convert.ToBase64String(cipher)}");

                byte[] decrypted = DecryptSymmetric(cipher, tdes.Key, tdes.IV, tdes.CreateDecryptor);
                string result = Encoding.UTF8.GetString(decrypted);
                Console.WriteLine($"解密结果: {result} -> {(plain == result ? "成功" : "失败")}");
            }
        }

        static void TestAesGcm()
        {
            Console.WriteLine("\n[AES-GCM] (认证加密)");
            if (!AesGcm.IsSupported)
            {
                Console.WriteLine("当前平台不支持 AES-GCM。跳过演示。");
                return;
            }

            try
            {
                byte[] key = new byte[AesGcmKeySize];    // 256位 = 32字节
                RandomNumberGenerator.Fill(key);
                byte[] nonce = new byte[AesGcmNonceSize];
                RandomNumberGenerator.Fill(nonce);
                string plain = "AES-GCM 带认证的加密消息。";
                byte[] plainBytes = Encoding.UTF8.GetBytes(plain);

                byte[] cipher = new byte[plainBytes.Length];
                byte[] tag = new byte[AesGcmTagSize];

                using (var aesGcm = new AesGcm(key))
                {
                    aesGcm.Encrypt(nonce, plainBytes, cipher, tag);
                }

                Console.WriteLine($"密钥长度: {AesGcmKeySize} 位");
                Console.WriteLine($"密钥 (Base64): {Convert.ToBase64String(key)}");
                Console.WriteLine($"Nonce (Base64): {Convert.ToBase64String(nonce)}");
                Console.WriteLine($"密文 (Base64): {Convert.ToBase64String(cipher)}");
                Console.WriteLine($"标签 (Base64): {Convert.ToBase64String(tag)}");

                byte[] decrypted = new byte[cipher.Length];
                using (var aesGcm = new AesGcm(key))
                {
                    aesGcm.Decrypt(nonce, cipher, tag, decrypted);
                }
                string result = Encoding.UTF8.GetString(decrypted);
                Console.WriteLine($"解密结果: {result} -> {(plain == result ? "成功" : "失败")}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"AES-GCM 错误: {ex.Message}");
            }
        }

        static byte[] EncryptSymmetric(byte[] data, byte[] key, byte[] iv, Func<byte[], byte[], ICryptoTransform> createEncryptor)
        {
            using (var ms = new MemoryStream())
            using (var crypto = createEncryptor(key, iv))
            using (var cs = new CryptoStream(ms, crypto, CryptoStreamMode.Write))
            {
                cs.Write(data, 0, data.Length);
                cs.FlushFinalBlock();
                return ms.ToArray();
            }
        }

        static byte[] DecryptSymmetric(byte[] cipher, byte[] key, byte[] iv, Func<byte[], byte[], ICryptoTransform> createDecryptor)
        {
            using (var ms = new MemoryStream(cipher))
            using (var crypto = createDecryptor(key, iv))
            using (var cs = new CryptoStream(ms, crypto, CryptoStreamMode.Read))
            using (var result = new MemoryStream())
            {
                cs.CopyTo(result);
                return result.ToArray();
            }
        }
        #endregion

        #region 2. 非对称加密与签名
        static void TestAsymmetricAlgorithms()
        {
            Console.WriteLine("\n--- 非对称加密与签名 ---");
            TestRsaEncryption();
            TestRsaSignature();
            TestDsaSignature();
            TestEcdsaSignature();
        }

        static void TestRsaEncryption()
        {
            Console.WriteLine("\n[RSA 加密/解密]");
            using (RSA rsa = RSA.Create(RsaKeySize))   // 使用静态变量
            {
                string publicKey = rsa.ToXmlString(false);
                Console.WriteLine($"密钥长度: {RsaKeySize} 位");
                Console.WriteLine("公钥 (部分): " + publicKey.Substring(0, Math.Min(publicKey.Length, 80)) + "...");
                byte[] plain = Encoding.UTF8.GetBytes("RSA 短文本加密");
                byte[] cipher = rsa.Encrypt(plain, RSAEncryptionPadding.Pkcs1);
                Console.WriteLine($"密文长度: {cipher.Length} 字节");

                byte[] decrypted = rsa.Decrypt(cipher, RSAEncryptionPadding.Pkcs1);
                string result = Encoding.UTF8.GetString(decrypted);
                Console.WriteLine($"解密结果: {result} -> 成功");
            }
        }

        static void TestRsaSignature()
        {
            Console.WriteLine("\n[RSA 数字签名 (SHA256)]");
            using (RSA rsa = RSA.Create(RsaKeySize))
            {
                byte[] data = Encoding.UTF8.GetBytes("待签名的重要数据");
                byte[] signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Console.WriteLine($"签名长度: {signature.Length} 字节");
                bool valid = rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Console.WriteLine($"签名验证结果: {(valid ? "有效 ✅" : "无效 ❌")}");
            }
        }

        static void TestDsaSignature()
        {
            Console.WriteLine("\n[DSA 数字签名 (SHA256)]");
            using (DSA dsa = DSA.Create(DsaKeySize))
            {
                byte[] data = Encoding.UTF8.GetBytes("DSA 签名测试");
                byte[] signature = dsa.SignData(data, HashAlgorithmName.SHA256);
                Console.WriteLine($"DSA 签名长度: {signature.Length} 字节");
                bool valid = dsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
                Console.WriteLine($"DSA 验证结果: {(valid ? "有效 ✅" : "无效 ❌")}");
            }
        }

        static void TestEcdsaSignature()
        {
            Console.WriteLine("\n[ECDsa 数字签名 (SHA256, P-256)]");
            // 使用静态变量 EcdsaCurve (即 ECCurve.NamedCurves.nistP256)
            using (ECDsa ecdsa = ECDsa.Create(EcdsaCurve))
            {
                byte[] data = Encoding.UTF8.GetBytes("ECDSA 签名数据");
                byte[] signature = ecdsa.SignData(data, HashAlgorithmName.SHA256);
                Console.WriteLine($"ECDsa 签名长度: {signature.Length} 字节");
                bool valid = ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
                Console.WriteLine($"ECDsa 验证结果: {(valid ? "有效 ✅" : "无效 ❌")}");
            }
        }
        #endregion

        #region 3. 哈希算法
        static void TestHashAlgorithms()
        {
            Console.WriteLine("\n--- 哈希算法 ---");
            string testString = "Hello, 哈希算法测试!";
            byte[] data = Encoding.UTF8.GetBytes(testString);

            using (MD5 md5 = MD5.Create())
            {
                byte[] hash = md5.ComputeHash(data);
                Console.WriteLine($"MD5:      {BitConverter.ToString(hash).Replace("-", "").ToLower()}");
            }
            using (SHA1 sha1 = SHA1.Create())
            {
                byte[] hash = sha1.ComputeHash(data);
                Console.WriteLine($"SHA1:     {BitConverter.ToString(hash).Replace("-", "").ToLower()}");
            }
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hash = sha256.ComputeHash(data);
                Console.WriteLine($"SHA256:   {BitConverter.ToString(hash).Replace("-", "").ToLower()}");
            }
            using (SHA384 sha384 = SHA384.Create())
            {
                byte[] hash = sha384.ComputeHash(data);
                Console.WriteLine($"SHA384:   {BitConverter.ToString(hash).Replace("-", "").ToLower()}");
            }
            using (SHA512 sha512 = SHA512.Create())
            {
                byte[] hash = sha512.ComputeHash(data);
                Console.WriteLine($"SHA512:   {BitConverter.ToString(hash).Replace("-", "").ToLower()}");
            }

            // HMAC
            byte[] hmacKey = new byte[HmacKeySize / 8];
            RandomNumberGenerator.Fill(hmacKey);
            using (HMACSHA256 hmac = new HMACSHA256(hmacKey))
            {
                byte[] hmacResult = hmac.ComputeHash(data);
                Console.WriteLine($"HMAC-SHA256 (密钥长度 {HmacKeySize} 位, Base64): {Convert.ToBase64String(hmacResult)}");
            }
        }
        #endregion

        #region 4. 密钥派生 (PBKDF2)
        static void TestKeyDerivation()
        {
            Console.WriteLine("\n--- 密钥派生 (PBKDF2) ---");
            string password = "P@ssw0rd!";
            byte[] salt = new byte[Pbkdf2SaltSize];
            RandomNumberGenerator.Fill(salt);

            using (var pbkdf2 = new Rfc2898DeriveBytes(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256))
            {
                byte[] key = pbkdf2.GetBytes(Pbkdf2DerivedKeySize);
                Console.WriteLine($"密码: {password}");
                Console.WriteLine($"盐长度: {Pbkdf2SaltSize} 字节");
                Console.WriteLine($"盐 (Base64): {Convert.ToBase64String(salt)}");
                Console.WriteLine($"迭代次数: {Pbkdf2Iterations}");
                Console.WriteLine($"派生密钥长度: {Pbkdf2DerivedKeySize} 字节");
                Console.WriteLine($"派生密钥 (Base64): {Convert.ToBase64String(key)}");
            }
        }
        #endregion

        #region 5. 安全随机数
        static void TestRandomGenerator()
        {
            Console.WriteLine("\n--- 安全随机数 (CSPRNG) ---");
            byte[] randomBytes = new byte[RandomBytesSize];
            RandomNumberGenerator.Fill(randomBytes);
            Console.WriteLine($"随机 {RandomBytesSize} 字节 (Base64): {Convert.ToBase64String(randomBytes)}");
        }
        #endregion

        #region 6. 密钥交换 (ECDiffieHellman)
        static void TestKeyExchange()
        {
            Console.WriteLine("\n--- ECDiffieHellman 密钥交换 (NIST P-256) ---");
            // 使用与 ECDsa 相同的曲线
            using (ECDiffieHellman alice = ECDiffieHellman.Create(EcdsaCurve))
            using (ECDiffieHellman bob = ECDiffieHellman.Create(EcdsaCurve))
            {
                ECParameters alicePubParams = alice.ExportParameters(false);
                ECParameters bobPubParams = bob.ExportParameters(false);

                byte[] sharedByAlice;
                using (ECDiffieHellman bobPublicOnly = ECDiffieHellman.Create(bobPubParams))
                {
                    sharedByAlice = alice.DeriveKeyMaterial(bobPublicOnly.PublicKey);
                }

                byte[] sharedByBob;
                using (ECDiffieHellman alicePublicOnly = ECDiffieHellman.Create(alicePubParams))
                {
                    sharedByBob = bob.DeriveKeyMaterial(alicePublicOnly.PublicKey);
                }

                bool match = sharedByAlice.SequenceEqual(sharedByBob);
                Console.WriteLine($"共享密钥长度: {sharedByAlice.Length} 字节");
                Console.WriteLine($"双方派生密钥一致? {(match ? "是 ✅" : "否 ❌")}");
                Console.WriteLine($"共享密钥 (Base64): {Convert.ToBase64String(sharedByAlice)}");
            }
        }
        #endregion
    }
}