using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLS13Record;
using CrypTool.Plugins.TLS13ServerHello;
using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Text;

namespace UnitTests
{
    [TestClass]
    public class TLS13RecordTest
    {
        [TestMethod]
        public void CipherSuiteCodeOnlyAes128RoundTripsWithoutTranscript()
        {
            byte[] key = SequentialBytes(16, 0x11);
            byte[] iv = SequentialBytes(12, 0x21);
            byte[] data = Encoding.ASCII.GetBytes("imported AES-128 state");

            TLS13RecordResult encrypted = BuildEncryptWithSuiteCode(
                data, key, iv, 0x1301, 0, 0);
            TLS13RecordResult decrypted = BuildDecryptWithSuiteCode(
                encrypted.TLSCiphertextBytes, key, iv, 0x1301, 0);

            CollectionAssert.AreEqual(data, decrypted.ApplicationDataBytes);
            Assert.AreEqual(
                TLS13CipherSuite.TlsAes128GcmSha256,
                encrypted.CipherSuite);
            StringAssert.Contains(encrypted.RecordSummary, "AES-128-GCM");
        }

        [TestMethod]
        public void CipherSuiteCodeOnlyAes256RoundTripsWithoutTranscript()
        {
            byte[] key = SequentialBytes(32, 0x31);
            byte[] iv = SequentialBytes(12, 0x51);
            byte[] data = Encoding.ASCII.GetBytes("imported AES-256 state");

            TLS13RecordResult encrypted = BuildEncryptWithSuiteCode(
                data, key, iv, 0x1302, 0, 4);
            TLS13RecordResult decrypted = BuildDecryptWithSuiteCode(
                encrypted.TLSCiphertextBytes, key, iv, 0x1302, 0);

            CollectionAssert.AreEqual(data, decrypted.ApplicationDataBytes);
            Assert.AreEqual(4, decrypted.PaddingLength);
            Assert.AreEqual(
                TLS13CipherSuite.TlsAes256GcmSha384,
                encrypted.CipherSuite);
            StringAssert.Contains(encrypted.RecordSummary, "AES-256-GCM");
        }

        [TestMethod]
        public void MatchingTranscriptAndCipherSuiteCodeSucceed()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            TLS13RecordResult result = TLS13RecordBuilder.Build(
                TLS13RecordAction.Encrypt,
                new byte[] { 1, 2 },
                new byte[16],
                new byte[12],
                transcript,
                true,
                0x1301,
                0,
                0);

            Assert.IsTrue(result.AuthenticationVerified);
        }

        [TestMethod]
        public void MismatchingTranscriptAndCipherSuiteCodeAreRejected()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            AssertRejected(delegate
            {
                TLS13RecordBuilder.Build(
                    TLS13RecordAction.Encrypt,
                    new byte[] { 1 },
                    new byte[16],
                    new byte[12],
                    transcript,
                    true,
                    0x1302,
                    0,
                    0);
            });
        }

        [TestMethod]
        public void UnsupportedActuallySuppliedCipherSuiteCodeIsRejected()
        {
            TLS13Record plugin = new TLS13Record();
            plugin.ClientApplicationKey = new byte[16];
            plugin.ClientApplicationIV = new byte[12];
            plugin.NegotiatedCipherSuiteCode = 0x1303;
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();

            Assert.AreEqual(0, plugin.TLSCiphertextBytes.Length);
            StringAssert.Contains(plugin.RecordSummary, "failed");
        }

        [TestMethod]
        public void DefaultIntegerWithoutPublicationIsNotARecordSuiteSource()
        {
            TLS13Record plugin = new TLS13Record();
            plugin.ClientApplicationKey = new byte[16];
            plugin.ClientApplicationIV = new byte[12];
            plugin.InputBytes = new byte[] { 1 };
            Assert.AreEqual(0, plugin.NegotiatedCipherSuiteCode);

            plugin.Execute();

            Assert.IsNull(plugin.TLSCiphertextBytes);
            Assert.IsNull(plugin.RecordSummary);
        }

        [TestMethod]
        public void ComponentRunsWhenSuiteCodeArrivesLast()
        {
            TLS13Record plugin = new TLS13Record();
            plugin.InputBytes = new byte[] { 1 };
            plugin.ClientApplicationKey = new byte[16];
            plugin.ClientApplicationIV = new byte[12];
            plugin.NegotiatedCipherSuiteCode = 0x1301;

            AssertSingleSequenceZeroOperation(plugin);
        }

        [TestMethod]
        public void ComponentRunsWhenInputBytesArriveLast()
        {
            TLS13Record plugin = new TLS13Record();
            plugin.NegotiatedCipherSuiteCode = 0x1301;
            plugin.ClientApplicationKey = new byte[16];
            plugin.ClientApplicationIV = new byte[12];
            plugin.InputBytes = new byte[] { 1 };

            AssertSingleSequenceZeroOperation(plugin);
        }

        [TestMethod]
        public void IncompletePublicationsRemainNotReadyUntilInputArrives()
        {
            TLS13Record plugin = new TLS13Record();
            plugin.ClientApplicationKey = new byte[16];
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.ClientApplicationIV = new byte[12];
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.NegotiatedCipherSuiteCode = 0x1301;
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.InputBytes = new byte[] { 1 };
            AssertSingleSequenceZeroOperation(plugin);
        }

        [TestMethod]
        public void InputFirstPublicationOrderConsumesOneSequenceOnly()
        {
            TLS13Record plugin = new TLS13Record();
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.NegotiatedCipherSuiteCode = 0x1301;
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.ClientApplicationKey = new byte[16];
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.ClientApplicationIV = new byte[12];
            AssertSingleSequenceZeroOperation(plugin);
        }

        [TestMethod]
        public void ClientToServerEncryptAndDecryptUseClientKeyMaterial()
        {
            byte[] clientKey = SequentialBytes(16, 0x10);
            byte[] clientIv = SequentialBytes(12, 0x20);
            byte[] data = Encoding.ASCII.GetBytes("client direction");

            TLS13Record encrypt = new TLS13Record();
            encrypt.ClientApplicationKey = clientKey;
            encrypt.ClientApplicationIV = clientIv;
            encrypt.NegotiatedCipherSuiteCode = 0x1301;
            encrypt.InputBytes = data;
            encrypt.Execute();

            TLS13RecordResult expected = BuildEncryptWithSuiteCode(
                data, clientKey, clientIv, 0x1301, 0, 0);
            CollectionAssert.AreEqual(
                expected.TLSCiphertextBytes,
                encrypt.TLSCiphertextBytes);
            StringAssert.Contains(encrypt.RecordSummary, "Client -> Server");

            TLS13Record decrypt = new TLS13Record();
            TLS13RecordSettings decryptSettings =
                (TLS13RecordSettings)decrypt.Settings;
            decryptSettings.Action = TLS13RecordAction.Decrypt;
            decrypt.ClientApplicationKey = clientKey;
            decrypt.ClientApplicationIV = clientIv;
            decrypt.NegotiatedCipherSuiteCode = 0x1301;
            decrypt.InputBytes = encrypt.TLSCiphertextBytes;
            decrypt.Execute();

            CollectionAssert.AreEqual(data, decrypt.ApplicationDataBytes);
            Assert.IsTrue(decrypt.AuthenticationVerified);
            StringAssert.Contains(
                decrypt.RecordSummary,
                "Authentication result: PASS");
        }

        [TestMethod]
        public void ServerToClientEncryptAndDecryptUseServerKeyMaterial()
        {
            byte[] serverKey = SequentialBytes(32, 0x30);
            byte[] serverIv = SequentialBytes(12, 0x50);
            byte[] data = Encoding.ASCII.GetBytes("server direction");

            TLS13Record encrypt = new TLS13Record();
            TLS13RecordSettings encryptSettings =
                (TLS13RecordSettings)encrypt.Settings;
            encryptSettings.Direction = TLS13RecordDirection.ServerToClient;
            encrypt.ServerApplicationKey = serverKey;
            encrypt.ServerApplicationIV = serverIv;
            encrypt.NegotiatedCipherSuiteCode = 0x1302;
            encrypt.InputBytes = data;
            encrypt.Execute();

            TLS13RecordResult expected = BuildEncryptWithSuiteCode(
                data, serverKey, serverIv, 0x1302, 0, 0);
            CollectionAssert.AreEqual(
                expected.TLSCiphertextBytes,
                encrypt.TLSCiphertextBytes);
            StringAssert.Contains(encrypt.RecordSummary, "Server -> Client");

            TLS13Record decrypt = new TLS13Record();
            TLS13RecordSettings decryptSettings =
                (TLS13RecordSettings)decrypt.Settings;
            decryptSettings.Action = TLS13RecordAction.Decrypt;
            decryptSettings.Direction = TLS13RecordDirection.ServerToClient;
            decrypt.ServerApplicationKey = serverKey;
            decrypt.ServerApplicationIV = serverIv;
            decrypt.NegotiatedCipherSuiteCode = 0x1302;
            decrypt.InputBytes = encrypt.TLSCiphertextBytes;
            decrypt.Execute();

            CollectionAssert.AreEqual(data, decrypt.ApplicationDataBytes);
            Assert.IsTrue(decrypt.AuthenticationVerified);
        }

        [TestMethod]
        public void UnselectedMissingOrMalformedKeyMaterialDoesNotBlockDirection()
        {
            TLS13Record client = new TLS13Record();
            client.ClientApplicationKey = new byte[16];
            client.ClientApplicationIV = new byte[12];
            client.ServerApplicationKey = new byte[1];
            client.ServerApplicationIV = new byte[1];
            client.NegotiatedCipherSuiteCode = 0x1301;
            client.InputBytes = new byte[] { 1 };
            client.Execute();
            Assert.IsTrue(client.AuthenticationVerified);

            TLS13Record server = new TLS13Record();
            ((TLS13RecordSettings)server.Settings).Direction =
                TLS13RecordDirection.ServerToClient;
            server.ServerApplicationKey = new byte[16];
            server.ServerApplicationIV = new byte[12];
            server.NegotiatedCipherSuiteCode = 0x1301;
            server.InputBytes = new byte[] { 2 };
            server.Execute();
            Assert.IsTrue(server.AuthenticationVerified);
        }

        [TestMethod]
        public void InvalidSelectedDirectionalKeyOrIvIsRejected()
        {
            TLS13Record client = new TLS13Record();
            client.ClientApplicationKey = new byte[15];
            client.ClientApplicationIV = new byte[12];
            client.NegotiatedCipherSuiteCode = 0x1301;
            client.InputBytes = new byte[] { 1 };
            client.Execute();
            StringAssert.Contains(client.RecordSummary, "failed");

            TLS13Record server = new TLS13Record();
            ((TLS13RecordSettings)server.Settings).Direction =
                TLS13RecordDirection.ServerToClient;
            server.ServerApplicationKey = new byte[15];
            server.ServerApplicationIV = new byte[12];
            server.NegotiatedCipherSuiteCode = 0x1301;
            server.InputBytes = new byte[] { 1 };
            server.Execute();
            StringAssert.Contains(server.RecordSummary, "failed");

            TLS13Record wrongIv = new TLS13Record();
            wrongIv.ClientApplicationKey = new byte[16];
            wrongIv.ClientApplicationIV = new byte[11];
            wrongIv.NegotiatedCipherSuiteCode = 0x1301;
            wrongIv.InputBytes = new byte[] { 1 };
            wrongIv.Execute();
            StringAssert.Contains(wrongIv.RecordSummary, "failed");
        }

        [TestMethod]
        public void DirectionAndActionChangesRequireNewExecutionEpoch()
        {
            byte[] clientKey = SequentialBytes(16, 1);
            byte[] clientIv = SequentialBytes(12, 2);
            TLS13Record plugin = CreateEncryptPlugin(
                clientKey,
                clientIv,
                BuildNegotiationTranscript(
                    TLS13CipherSuite.TlsAes128GcmSha256));
            plugin.ServerApplicationKey = SequentialBytes(16, 3);
            plugin.ServerApplicationIV = SequentialBytes(12, 4);
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);

            TLS13RecordSettings settings = (TLS13RecordSettings)plugin.Settings;
            settings.Direction = TLS13RecordDirection.ServerToClient;
            plugin.InputBytes = new byte[] { 2 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes.Length);
            StringAssert.Contains(plugin.RecordSummary, "restart");

            settings.Direction = TLS13RecordDirection.ClientToServer;
            plugin.InputBytes = new byte[] { 3 };
            plugin.Execute();
            Assert.AreEqual(1, plugin.SequenceNumberBytes[7]);

            settings.Action = TLS13RecordAction.Decrypt;
            plugin.InputBytes = new byte[] { 4 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes.Length);
            StringAssert.Contains(plugin.RecordSummary, "restart");

            settings.Action = TLS13RecordAction.Encrypt;
            plugin.InputBytes = new byte[] { 5 };
            plugin.Execute();
            Assert.AreEqual(2, plugin.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void SelectedKeyAndIvChangesRequireNewExecutionEpoch()
        {
            byte[] key = SequentialBytes(16, 5);
            byte[] iv = SequentialBytes(12, 6);
            TLS13Record plugin = CreateEncryptPlugin(
                key,
                iv,
                BuildNegotiationTranscript(
                    TLS13CipherSuite.TlsAes128GcmSha256));
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();

            plugin.ClientApplicationKey = SequentialBytes(16, 7);
            plugin.InputBytes = new byte[] { 2 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes.Length);

            plugin.ClientApplicationKey = key;
            plugin.InputBytes = new byte[] { 3 };
            plugin.Execute();
            Assert.AreEqual(1, plugin.SequenceNumberBytes[7]);

            plugin.ClientApplicationIV = SequentialBytes(12, 8);
            plugin.InputBytes = new byte[] { 4 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes.Length);

            plugin.ClientApplicationIV = iv;
            plugin.InputBytes = new byte[] { 5 };
            plugin.Execute();
            Assert.AreEqual(2, plugin.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void UnselectedKeyChangesDoNotInvalidateEpochAndPreExecutionResetsLock()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            TLS13Record plugin = CreateEncryptPlugin(
                SequentialBytes(16, 9),
                SequentialBytes(12, 10),
                transcript);
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();

            plugin.ServerApplicationKey = new byte[1];
            plugin.ServerApplicationIV = new byte[1];
            plugin.InputBytes = new byte[] { 2 };
            plugin.Execute();
            Assert.AreEqual(1, plugin.SequenceNumberBytes[7]);

            plugin.PreExecution();
            TLS13RecordSettings settings = (TLS13RecordSettings)plugin.Settings;
            settings.Direction = TLS13RecordDirection.ServerToClient;
            plugin.ServerApplicationKey = SequentialBytes(16, 11);
            plugin.ServerApplicationIV = SequentialBytes(12, 12);
            plugin.HandshakeTranscriptThroughServerFinished = transcript;
            plugin.InputBytes = new byte[] { 3 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void ServerDirectionalInputsMayArriveInAnyOrder()
        {
            TLS13Record plugin = new TLS13Record();
            ((TLS13RecordSettings)plugin.Settings).Direction =
                TLS13RecordDirection.ServerToClient;
            plugin.ServerApplicationIV = new byte[12];
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.NegotiatedCipherSuiteCode = 0x1301;
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.ServerApplicationKey = new byte[16];
            AssertSingleSequenceZeroOperation(plugin);
        }

        [TestMethod]
        public void Aes128ApplicationRecordRoundTrips()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 0x10);
            byte[] iv = SequentialBytes(12, 0x20);
            byte[] data = Encoding.ASCII.GetBytes("CrypXury TLS 1.3 record");

            TLS13RecordResult encrypted = BuildEncrypt(
                data, key, iv, transcript, 0, 0);
            TLS13RecordResult decrypted = BuildDecrypt(
                encrypted.TLSCiphertextBytes, key, iv, transcript, 0);

            CollectionAssert.AreEqual(data, decrypted.ApplicationDataBytes);
            CollectionAssert.AreEqual(
                encrypted.TLSInnerPlaintextBytes,
                decrypted.TLSInnerPlaintextBytes);
            Assert.IsTrue(decrypted.AuthenticationVerified);
            Assert.AreEqual(0x17, encrypted.TLSCiphertextBytes[0]);
            Assert.AreEqual(0x03, encrypted.TLSCiphertextBytes[1]);
            Assert.AreEqual(0x03, encrypted.TLSCiphertextBytes[2]);
        }

        [TestMethod]
        public void Aes256ApplicationRecordRoundTrips()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes256GcmSha384);
            byte[] key = SequentialBytes(32, 0x30);
            byte[] iv = SequentialBytes(12, 0x40);
            byte[] data = Encoding.UTF8.GetBytes("AES-256-GCM application data");

            TLS13RecordResult encrypted = BuildEncrypt(
                data, key, iv, transcript, 0, 7);
            TLS13RecordResult decrypted = BuildDecrypt(
                encrypted.TLSCiphertextBytes, key, iv, transcript, 0);

            Assert.AreEqual(
                TLS13CipherSuite.TlsAes256GcmSha384,
                encrypted.CipherSuite);
            CollectionAssert.AreEqual(data, decrypted.ApplicationDataBytes);
            Assert.AreEqual(7, decrypted.PaddingLength);
            Assert.AreEqual(16, encrypted.AuthenticationTag.Length);
        }

        [TestMethod]
        public void ZeroAndNonzeroPaddingAreEncodedAndRecovered()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 1);
            byte[] iv = SequentialBytes(12, 2);
            byte[] data = new byte[] { 1, 2, 3 };

            TLS13RecordResult zero = BuildEncrypt(
                data, key, iv, transcript, 0, 0);
            Assert.AreEqual(4, zero.TLSInnerPlaintextBytes.Length);
            Assert.AreEqual(0x17, zero.TLSInnerPlaintextBytes[3]);

            TLS13RecordResult padded = BuildEncrypt(
                data, key, iv, transcript, 0, 9);
            TLS13RecordResult recovered = BuildDecrypt(
                padded.TLSCiphertextBytes, key, iv, transcript, 0);
            Assert.AreEqual(13, padded.TLSInnerPlaintextBytes.Length);
            Assert.AreEqual(9, recovered.PaddingLength);
            CollectionAssert.AreEqual(data, recovered.ApplicationDataBytes);
        }

        [TestMethod]
        public void NonceUsesBigEndianSequenceNumberXorIv()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 0x50);
            byte[] iv = SequentialBytes(12, 0x60);

            TLS13RecordResult first = BuildEncrypt(
                new byte[] { 1 }, key, iv, transcript, 0, 0);
            CollectionAssert.AreEqual(iv, first.RecordNonce);
            CollectionAssert.AreEqual(new byte[8], first.SequenceNumberBytes);

            TLS13RecordResult second = BuildEncrypt(
                new byte[] { 2 }, key, iv, transcript, 1, 0);
            byte[] expectedNonce = TLSBinary.CopyOrEmpty(iv);
            expectedNonce[11] ^= 1;
            CollectionAssert.AreEqual(expectedNonce, second.RecordNonce);
            Assert.AreEqual(1, second.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void ComponentConsumesEachInputPublicationOnlyOnce()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            TLS13Record plugin = CreateEncryptPlugin(
                SequentialBytes(16, 3),
                SequentialBytes(12, 4),
                transcript);

            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);

            plugin.ClientApplicationIV = SequentialBytes(12, 4);
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);

            plugin.InputBytes = new byte[] { 2 };
            plugin.Execute();
            Assert.AreEqual(1, plugin.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void ExecutionEpochResetAndStopHaveDefinedSequenceBehavior()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            TLS13Record plugin = CreateEncryptPlugin(
                SequentialBytes(16, 12),
                SequentialBytes(12, 13),
                transcript);

            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);

            plugin.Stop();
            plugin.InputBytes = new byte[] { 2 };
            plugin.Execute();
            Assert.AreEqual(1, plugin.SequenceNumberBytes[7]);

            plugin.PreExecution();
            plugin.InputBytes = new byte[] { 3 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void FailedAuthenticationDoesNotAdvanceSequence()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 5);
            byte[] iv = SequentialBytes(12, 6);
            TLS13RecordResult encrypted = BuildEncrypt(
                new byte[] { 7, 8 }, key, iv, transcript, 0, 0);
            byte[] damaged = Copy(encrypted.TLSCiphertextBytes);
            damaged[damaged.Length - 1] ^= 1;

            TLS13Record plugin = new TLS13Record();
            ((TLS13RecordSettings)plugin.Settings).Action =
                TLS13RecordAction.Decrypt;
            plugin.ClientApplicationKey = key;
            plugin.ClientApplicationIV = iv;
            plugin.HandshakeTranscriptThroughServerFinished = transcript;
            plugin.InputBytes = damaged;
            plugin.Execute();
            Assert.IsFalse(plugin.AuthenticationVerified);
            Assert.AreEqual(0, plugin.ApplicationDataBytes.Length);
            Assert.AreEqual(0, plugin.SequenceNumberBytes.Length);
            StringAssert.Contains(
                plugin.RecordSummary,
                "Authentication result: FAIL");

            plugin.InputBytes = encrypted.TLSCiphertextBytes;
            plugin.Execute();
            Assert.IsTrue(plugin.AuthenticationVerified);
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);
        }

        [TestMethod]
        public void CiphertextTagHeaderAndWrongKeyTamperingAreRejected()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 7);
            byte[] iv = SequentialBytes(12, 8);
            TLS13RecordResult encrypted = BuildEncrypt(
                new byte[] { 9, 10, 11 }, key, iv, transcript, 0, 0);

            byte[] ciphertextChanged = Copy(encrypted.TLSCiphertextBytes);
            ciphertextChanged[5] ^= 1;
            AssertRejected(delegate
            {
                BuildDecrypt(ciphertextChanged, key, iv, transcript, 0);
            });

            byte[] tagChanged = Copy(encrypted.TLSCiphertextBytes);
            tagChanged[tagChanged.Length - 1] ^= 1;
            AssertRejected(delegate
            {
                BuildDecrypt(tagChanged, key, iv, transcript, 0);
            });

            byte[] headerChanged = new byte[encrypted.TLSCiphertextBytes.Length + 1];
            Buffer.BlockCopy(
                encrypted.TLSCiphertextBytes,
                0,
                headerChanged,
                0,
                encrypted.TLSCiphertextBytes.Length);
            int changedLength = TLSBinary.ReadUInt16(headerChanged, 3) + 1;
            byte[] length = TLSBinary.WriteUInt16(changedLength);
            headerChanged[3] = length[0];
            headerChanged[4] = length[1];
            AssertRejected(delegate
            {
                BuildDecrypt(headerChanged, key, iv, transcript, 0);
            });

            byte[] wrongKey = Copy(key);
            wrongKey[0] ^= 1;
            AssertRejected(delegate
            {
                BuildDecrypt(
                    encrypted.TLSCiphertextBytes,
                    wrongKey,
                    iv,
                    transcript,
                    0);
            });
        }

        [TestMethod]
        public void KeyAndIvLengthsMustMatchNegotiatedSuite()
        {
            byte[] aes128 = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] aes256 = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes256GcmSha384);

            AssertRejected(delegate
            {
                BuildEncrypt(
                    new byte[] { 1 },
                    new byte[32],
                    new byte[12],
                    aes128,
                    0,
                    0);
            });
            AssertRejected(delegate
            {
                BuildEncrypt(
                    new byte[] { 1 },
                    new byte[16],
                    new byte[12],
                    aes256,
                    0,
                    0);
            });
            AssertRejected(delegate
            {
                BuildEncrypt(
                    new byte[] { 1 },
                    new byte[16],
                    new byte[11],
                    aes128,
                    0,
                    0);
            });
        }

        [TestMethod]
        public void MalformedHeadersAndLengthsAreRejected()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 9);
            byte[] iv = SequentialBytes(12, 10);
            TLS13RecordResult encrypted = BuildEncrypt(
                new byte[] { 1 }, key, iv, transcript, 0, 0);

            AssertRejected(delegate
            {
                BuildDecrypt(new byte[10], key, iv, transcript, 0);
            });

            byte[] wrongLength = Copy(encrypted.TLSCiphertextBytes);
            wrongLength[4]--;
            AssertRejected(delegate
            {
                BuildDecrypt(wrongLength, key, iv, transcript, 0);
            });

            byte[] wrongType = Copy(encrypted.TLSCiphertextBytes);
            wrongType[0] = 0x16;
            AssertRejected(delegate
            {
                BuildDecrypt(wrongType, key, iv, transcript, 0);
            });

            byte[] wrongVersion = Copy(encrypted.TLSCiphertextBytes);
            wrongVersion[2] = 0x02;
            AssertRejected(delegate
            {
                BuildDecrypt(wrongVersion, key, iv, transcript, 0);
            });
        }

        [TestMethod]
        public void MissingInputsReturnSilentlyAndFailureClearsStaleOutputs()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            TLS13Record plugin = new TLS13Record();
            plugin.Execute();
            Assert.IsNull(plugin.TLSCiphertextBytes);

            plugin.ClientApplicationKey = new byte[16];
            plugin.ClientApplicationIV = new byte[12];
            plugin.HandshakeTranscriptThroughServerFinished = transcript;
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.IsTrue(plugin.TLSCiphertextBytes.Length > 0);

            plugin.ClientApplicationIV = new byte[11];
            plugin.InputBytes = new byte[] { 2 };
            plugin.Execute();
            Assert.AreEqual(0, plugin.TLSCiphertextBytes.Length);
            Assert.AreEqual(0, plugin.ApplicationDataBytes.Length);
            Assert.AreEqual(0, plugin.RecordNonce.Length);
            Assert.IsFalse(plugin.AuthenticationVerified);
        }

        [TestMethod]
        public void ApplicationDataLengthBoundaryIsEnforced()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = new byte[16];
            byte[] iv = new byte[12];

            TLS13RecordResult maximum = BuildEncrypt(
                new byte[TLS13RecordBuilder.MaximumApplicationDataLength],
                key,
                iv,
                transcript,
                0,
                0);
            Assert.AreEqual(
                TLS13RecordBuilder.MaximumApplicationDataLength + 1,
                maximum.TLSInnerPlaintextBytes.Length);

            AssertRejected(delegate
            {
                BuildEncrypt(
                    new byte[TLS13RecordBuilder.MaximumApplicationDataLength + 1],
                    key,
                    iv,
                    transcript,
                    0,
                    0);
            });
        }

        [TestMethod]
        public void BothCipherSuitesResolveFromCanonicalHandshakeBytes()
        {
            TLS13RecordResult aes128 = BuildEncrypt(
                new byte[] { 1 },
                new byte[16],
                new byte[12],
                BuildNegotiationTranscript(
                    TLS13CipherSuite.TlsAes128GcmSha256),
                0,
                0);
            TLS13RecordResult aes256 = BuildEncrypt(
                new byte[] { 1 },
                new byte[32],
                new byte[12],
                BuildNegotiationTranscript(
                    TLS13CipherSuite.TlsAes256GcmSha384),
                0,
                0);

            Assert.AreEqual(
                TLS13CipherSuite.TlsAes128GcmSha256,
                aes128.CipherSuite);
            Assert.AreEqual(
                TLS13CipherSuite.TlsAes256GcmSha384,
                aes256.CipherSuite);
        }

        [TestMethod]
        public void SequenceNumberOverflowIsRejected()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            AssertRejected(delegate
            {
                BuildEncrypt(
                    new byte[] { 1 },
                    new byte[16],
                    new byte[12],
                    transcript,
                    ulong.MaxValue,
                    0);
            });
        }

        [TestMethod]
        public void ProductionCiphertextMatchesDirectBouncyCastleAesGcm()
        {
            byte[] transcript = BuildNegotiationTranscript(
                TLS13CipherSuite.TlsAes128GcmSha256);
            byte[] key = SequentialBytes(16, 0x70);
            byte[] iv = SequentialBytes(12, 0x20);
            byte[] data = Encoding.ASCII.GetBytes("independent AEAD oracle");
            TLS13RecordResult result = BuildEncrypt(
                data, key, iv, transcript, 0, 3);

            byte[] header = Slice(result.TLSCiphertextBytes, 0, 5);
            byte[] expectedEncrypted = DirectBouncyCastleEncrypt(
                key,
                result.RecordNonce,
                header,
                result.TLSInnerPlaintextBytes);
            byte[] actualEncrypted = Slice(
                result.TLSCiphertextBytes,
                5,
                result.TLSCiphertextBytes.Length - 5);
            CollectionAssert.AreEqual(expectedEncrypted, actualEncrypted);
        }

        [TestMethod]
        public void ApplicationDataReportsGenericContentAndRecoveredType()
        {
            byte[] data = Encoding.ASCII.GetBytes("application content");
            TLS13RecordResult encrypted = BuildEncryptWithSuiteCode(
                data, new byte[16], new byte[12], 0x1301, 0, 0);
            TLS13RecordResult decrypted = BuildDecryptWithSuiteCode(
                encrypted.TLSCiphertextBytes,
                new byte[16],
                new byte[12],
                0x1301,
                0);

            CollectionAssert.AreEqual(data, decrypted.RecordContentBytes);
            CollectionAssert.AreEqual(data, decrypted.ApplicationDataBytes);
            Assert.AreEqual(
                TLS13RecordBuilder.ApplicationDataContentType,
                decrypted.RecoveredInnerContentType);
            StringAssert.Contains(
                decrypted.RecordSummary,
                "Inner content type: application_data (0x17)");
        }

        [TestMethod]
        public void AlertAes128ClientToServerRoundTripsWithPadding()
        {
            AssertAlertRoundTrip(
                0x1301,
                new byte[16],
                TLS13RecordDirection.ClientToServer,
                7);
        }

        [TestMethod]
        public void AlertAes256ServerToClientRoundTripsWithoutPadding()
        {
            AssertAlertRoundTrip(
                0x1302,
                new byte[32],
                TLS13RecordDirection.ServerToClient,
                0);
        }

        [TestMethod]
        public void EncryptInnerContentTypeMayChangeWithinKeyEpoch()
        {
            TLS13Record plugin = new TLS13Record();
            TLS13RecordSettings settings =
                (TLS13RecordSettings)plugin.Settings;
            plugin.ClientApplicationKey = new byte[16];
            plugin.ClientApplicationIV = new byte[12];
            plugin.NegotiatedCipherSuiteCode = 0x1301;
            plugin.InputBytes = new byte[] { 1 };
            plugin.Execute();
            Assert.AreEqual(
                TLS13RecordBuilder.ApplicationDataContentType,
                plugin.RecoveredInnerContentType);
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);

            settings.InnerContentType = TLS13RecordInnerContentType.Alert;
            plugin.InputBytes = new byte[] { 1, 0 };
            plugin.Execute();

            Assert.IsTrue(plugin.AuthenticationVerified);
            Assert.AreEqual(
                TLS13RecordBuilder.AlertContentType,
                plugin.RecoveredInnerContentType);
            Assert.AreEqual(1, plugin.SequenceNumberBytes[7]);
        }

        private static void AssertAlertRoundTrip(
            int suiteCode,
            byte[] key,
            TLS13RecordDirection direction,
            int paddingLength)
        {
            byte[] alert = new byte[] { 1, 0 };
            byte[] iv = new byte[12];
            TLS13RecordResult encrypted = TLS13RecordBuilder.Build(
                TLS13RecordAction.Encrypt,
                direction,
                TLS13RecordInnerContentType.Alert,
                alert,
                key,
                iv,
                null,
                true,
                suiteCode,
                0,
                paddingLength);
            TLS13RecordResult decrypted = TLS13RecordBuilder.Build(
                TLS13RecordAction.Decrypt,
                direction,
                TLS13RecordInnerContentType.ApplicationData,
                encrypted.TLSCiphertextBytes,
                key,
                iv,
                null,
                true,
                suiteCode,
                0,
                0);

            CollectionAssert.AreEqual(alert, encrypted.RecordContentBytes);
            CollectionAssert.AreEqual(alert, decrypted.RecordContentBytes);
            Assert.AreEqual(0, encrypted.ApplicationDataBytes.Length);
            Assert.AreEqual(0, decrypted.ApplicationDataBytes.Length);
            Assert.AreEqual(
                TLS13RecordBuilder.AlertContentType,
                encrypted.RecoveredInnerContentType);
            Assert.AreEqual(
                TLS13RecordBuilder.AlertContentType,
                decrypted.RecoveredInnerContentType);
            Assert.AreEqual(paddingLength, decrypted.PaddingLength);
            StringAssert.Contains(
                encrypted.RecordSummary,
                "Inner content type: alert (0x15)");
            StringAssert.Contains(
                decrypted.RecordSummary,
                "Inner content type: alert (0x15)");
        }

        private static TLS13Record CreateEncryptPlugin(
            byte[] key,
            byte[] iv,
            byte[] transcript)
        {
            TLS13Record plugin = new TLS13Record();
            plugin.ClientApplicationKey = key;
            plugin.ClientApplicationIV = iv;
            plugin.HandshakeTranscriptThroughServerFinished = transcript;
            return plugin;
        }

        private static void AssertSingleSequenceZeroOperation(
            TLS13Record plugin)
        {
            plugin.Execute();
            Assert.IsTrue(plugin.AuthenticationVerified);
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);
            byte[] firstCiphertext = Copy(plugin.TLSCiphertextBytes);

            plugin.Execute();
            Assert.AreEqual(0, plugin.SequenceNumberBytes[7]);
            CollectionAssert.AreEqual(firstCiphertext, plugin.TLSCiphertextBytes);
        }

        private static TLS13RecordResult BuildEncrypt(
            byte[] data,
            byte[] key,
            byte[] iv,
            byte[] transcript,
            ulong sequenceNumber,
            int paddingLength)
        {
            return TLS13RecordBuilder.Build(
                TLS13RecordAction.Encrypt,
                data,
                key,
                iv,
                transcript,
                sequenceNumber,
                paddingLength);
        }

        private static TLS13RecordResult BuildDecrypt(
            byte[] record,
            byte[] key,
            byte[] iv,
            byte[] transcript,
            ulong sequenceNumber)
        {
            return TLS13RecordBuilder.Build(
                TLS13RecordAction.Decrypt,
                record,
                key,
                iv,
                transcript,
                sequenceNumber,
                0);
        }

        private static TLS13RecordResult BuildEncryptWithSuiteCode(
            byte[] data,
            byte[] key,
            byte[] iv,
            int suiteCode,
            ulong sequenceNumber,
            int paddingLength)
        {
            return TLS13RecordBuilder.Build(
                TLS13RecordAction.Encrypt,
                data,
                key,
                iv,
                null,
                true,
                suiteCode,
                sequenceNumber,
                paddingLength);
        }

        private static TLS13RecordResult BuildDecryptWithSuiteCode(
            byte[] record,
            byte[] key,
            byte[] iv,
            int suiteCode,
            ulong sequenceNumber)
        {
            return TLS13RecordBuilder.Build(
                TLS13RecordAction.Decrypt,
                record,
                key,
                iv,
                null,
                true,
                suiteCode,
                sequenceNumber,
                0);
        }

        private static byte[] BuildNegotiationTranscript(
            TLS13CipherSuite cipherSuite)
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build(
                    "",
                    TLS13NamedGroup.Secp256r1,
                    cipherSuite);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp256r1,
                    cipherSuite);
            return TLSBinary.Concat(
                client.ClientHelloBytes,
                server.ServerHelloBytes);
        }

        private static byte[] DirectBouncyCastleEncrypt(
            byte[] key,
            byte[] nonce,
            byte[] aad,
            byte[] plaintext)
        {
            GcmBlockCipher cipher = new GcmBlockCipher(new AesEngine());
            cipher.Init(
                true,
                new AeadParameters(new KeyParameter(key), 128, nonce, aad));
            byte[] output = new byte[cipher.GetOutputSize(plaintext.Length)];
            int length = cipher.ProcessBytes(
                plaintext, 0, plaintext.Length, output, 0);
            length += cipher.DoFinal(output, length);
            Assert.AreEqual(output.Length, length);
            return output;
        }

        private static byte[] SequentialBytes(int length, int start)
        {
            byte[] result = new byte[length];
            for (int index = 0; index < result.Length; index++)
            {
                result[index] = (byte)(start + index);
            }

            return result;
        }

        private static byte[] Copy(byte[] value)
        {
            byte[] result = new byte[value.Length];
            Buffer.BlockCopy(value, 0, result, 0, value.Length);
            return result;
        }

        private static byte[] Slice(byte[] value, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(value, offset, result, 0, length);
            return result;
        }

        private static void AssertRejected(Action action)
        {
            try
            {
                action();
                Assert.Fail("Expected input to be rejected.");
            }
            catch (AssertFailedException)
            {
                throw;
            }
            catch (Exception)
            {
            }
        }
    }
}
