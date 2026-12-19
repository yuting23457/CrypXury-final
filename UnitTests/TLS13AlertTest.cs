using CrypTool.Plugins.TLS13Alert;
using CrypTool.Plugins.TLS13Record;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace UnitTests
{
    [TestClass]
    public class TLS13AlertTest
    {
        [TestMethod]
        public void EverySupportedDescriptionBuildsCanonicalTwoByteAlert()
        {
            for (int index = 0; index < SupportedDescriptions.Length; index++)
            {
                TLS13AlertDescription description =
                    (TLS13AlertDescription)System.Enum.ToObject(
                        typeof(TLS13AlertDescription),
                        index);
                TLS13AlertResult result = TLS13AlertBuilder.Build(description);
                bool closure =
                    description == TLS13AlertDescription.CloseNotify ||
                    description == TLS13AlertDescription.UserCanceled;

                Assert.AreEqual(2, result.AlertBytes.Length);
                Assert.AreEqual(
                    closure
                        ? TLS13AlertBuilder.WarningLevel
                        : TLS13AlertBuilder.FatalLevel,
                    result.AlertBytes[0]);
                Assert.AreEqual(ExpectedDescriptionCodes[index], result.AlertBytes[1]);
                Assert.AreEqual(SupportedDescriptions[index], description);
                Assert.AreEqual(closure, result.IsClosureAlert);
                Assert.AreEqual(!closure, result.IsFatalAlert);
            }
        }

        [TestMethod]
        public void EverySupportedDescriptionParsesWithTls13Severity()
        {
            for (int index = 0; index < SupportedDescriptions.Length; index++)
            {
                TLS13AlertDescription description = SupportedDescriptions[index];
                bool closure =
                    description == TLS13AlertDescription.CloseNotify ||
                    description == TLS13AlertDescription.UserCanceled;
                byte level = closure
                    ? TLS13AlertBuilder.WarningLevel
                    : TLS13AlertBuilder.FatalLevel;
                TLS13AlertResult result = TLS13AlertBuilder.Parse(
                    new[] { level, ExpectedDescriptionCodes[index] });

                Assert.AreEqual(
                    ExpectedDescriptionCodes[index],
                    result.AlertDescriptionCode);
                Assert.AreEqual(
                    TLS13AlertBuilder.GetDescriptionName(
                        ExpectedDescriptionCodes[index]),
                    result.AlertDescriptionName);
                Assert.AreEqual(closure, result.IsClosureAlert);
                Assert.AreEqual(!closure, result.IsFatalAlert);
                CollectionAssert.AreEqual(
                    new[] { level, ExpectedDescriptionCodes[index] },
                    result.AlertBytes);
            }
        }

        [TestMethod]
        public void EveryGuiSelectedIndexRoundTripsToItsRfcDescription()
        {
            for (int index = 0; index < SupportedDescriptions.Length; index++)
            {
                TLS13AlertDescription selection =
                    (TLS13AlertDescription)System.Enum.ToObject(
                        typeof(TLS13AlertDescription),
                        index);
                TLS13AlertResult built = TLS13AlertBuilder.Build(selection);
                TLS13AlertResult parsed = TLS13AlertBuilder.Parse(
                    built.AlertBytes);

                Assert.AreEqual(index, (int)selection);
                Assert.AreEqual(
                    ExpectedDescriptionCodes[index],
                    built.AlertDescriptionCode);
                Assert.AreEqual(
                    ExpectedDescriptionCodes[index],
                    parsed.AlertDescriptionCode);
                Assert.AreEqual(
                    TLS13AlertBuilder.GetDescriptionName(
                        ExpectedDescriptionCodes[index]),
                    parsed.AlertDescriptionName);
            }
        }

        [TestMethod]
        public void CanonicalWireExamplesAreExact()
        {
            CollectionAssert.AreEqual(
                new byte[] { 1, 0 },
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.CloseNotify).AlertBytes);
            CollectionAssert.AreEqual(
                new byte[] { 2, 20 },
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.BadRecordMac).AlertBytes);
            CollectionAssert.AreEqual(
                new byte[] { 2, 40 },
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.HandshakeFailure).AlertBytes);
            CollectionAssert.AreEqual(
                new byte[] { 1, 90 },
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.UserCanceled).AlertBytes);
        }

        [TestMethod]
        public void OverlappingGuiIndicesDoNotBecomeWrongRfcDescriptions()
        {
            AssertGuiIndexMapsToCode(10, 47);
            AssertGuiIndexMapsToCode(20, 109);
            AssertGuiIndexMapsToCode(22, 112);
        }

        [TestMethod]
        public void ClosureAlertsUseWarningAndErrorsUseFatal()
        {
            Assert.AreEqual(
                TLS13AlertBuilder.WarningLevel,
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.CloseNotify).AlertLevelCode);
            Assert.AreEqual(
                TLS13AlertBuilder.WarningLevel,
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.UserCanceled).AlertLevelCode);
            Assert.AreEqual(
                TLS13AlertBuilder.FatalLevel,
                TLS13AlertBuilder.Build(
                    TLS13AlertDescription.BadRecordMac).AlertLevelCode);
        }

        [TestMethod]
        public void WarningLevelErrorIsStillEffectivelyFatal()
        {
            TLS13AlertResult result = TLS13AlertBuilder.Parse(
                new byte[]
                {
                    TLS13AlertBuilder.WarningLevel,
                    20
                });

            Assert.IsTrue(result.IsFatalAlert);
            Assert.IsFalse(result.IsClosureAlert);
            Assert.AreEqual(TLS13AlertBuilder.WarningLevel, result.AlertLevelCode);
        }

        [TestMethod]
        public void UnknownDescriptionIsPreservedAndTreatedAsFatal()
        {
            TLS13AlertResult result = TLS13AlertBuilder.Parse(
                new byte[] { TLS13AlertBuilder.WarningLevel, 200 });

            CollectionAssert.AreEqual(
                new byte[] { TLS13AlertBuilder.WarningLevel, 200 },
                result.AlertBytes);
            Assert.AreEqual(200, result.AlertDescriptionCode);
            Assert.AreEqual("Unknown(200)", result.AlertDescriptionName);
            Assert.IsFalse(result.IsClosureAlert);
            Assert.IsTrue(result.IsFatalAlert);
        }

        [TestMethod]
        public void MalformedAlertLengthsAreRejected()
        {
            AssertRejected(new byte[0]);
            AssertRejected(new byte[] { 1 });
            AssertRejected(new byte[] { 1, 0, 0 });
        }

        [TestMethod]
        public void GenuineParseFailureClearsStaleOutputs()
        {
            TLS13Alert plugin = new TLS13Alert();
            TLS13AlertSettings settings =
                (TLS13AlertSettings)plugin.Settings;
            settings.Action = TLS13AlertAction.Parse;
            plugin.InputAlertBytes = new byte[] { 1, 0 };
            plugin.Execute();
            Assert.AreEqual(2, plugin.AlertBytes.Length);

            plugin.InputAlertBytes = new byte[] { 1 };
            plugin.Execute();

            Assert.AreEqual(0, plugin.AlertBytes.Length);
            Assert.AreEqual("", plugin.AlertDescriptionName);
            Assert.IsFalse(plugin.IsClosureAlert);
            Assert.IsFalse(plugin.IsFatalAlert);
            StringAssert.Contains(plugin.AlertSummary, "failed");
        }

        [TestMethod]
        public void ParseWithoutInputRemainsSilentlyNotReady()
        {
            TLS13Alert plugin = new TLS13Alert();
            TLS13AlertSettings settings =
                (TLS13AlertSettings)plugin.Settings;
            settings.Action = TLS13AlertAction.Parse;

            plugin.Execute();

            Assert.IsNull(plugin.AlertBytes);
            Assert.IsNull(plugin.AlertSummary);
        }

        [TestMethod]
        public void AlertBuildRecordRoundTripAndParseWorks()
        {
            AssertIntegrationRoundTrip(TLS13AlertDescription.CloseNotify);
            AssertIntegrationRoundTrip(TLS13AlertDescription.BadRecordMac);
        }

        private static readonly TLS13AlertDescription[] SupportedDescriptions =
        {
            TLS13AlertDescription.CloseNotify,
            TLS13AlertDescription.UnexpectedMessage,
            TLS13AlertDescription.BadRecordMac,
            TLS13AlertDescription.RecordOverflow,
            TLS13AlertDescription.HandshakeFailure,
            TLS13AlertDescription.BadCertificate,
            TLS13AlertDescription.UnsupportedCertificate,
            TLS13AlertDescription.CertificateRevoked,
            TLS13AlertDescription.CertificateExpired,
            TLS13AlertDescription.CertificateUnknown,
            TLS13AlertDescription.IllegalParameter,
            TLS13AlertDescription.UnknownCa,
            TLS13AlertDescription.AccessDenied,
            TLS13AlertDescription.DecodeError,
            TLS13AlertDescription.DecryptError,
            TLS13AlertDescription.ProtocolVersion,
            TLS13AlertDescription.InsufficientSecurity,
            TLS13AlertDescription.InternalError,
            TLS13AlertDescription.InappropriateFallback,
            TLS13AlertDescription.UserCanceled,
            TLS13AlertDescription.MissingExtension,
            TLS13AlertDescription.UnsupportedExtension,
            TLS13AlertDescription.UnrecognizedName,
            TLS13AlertDescription.BadCertificateStatusResponse,
            TLS13AlertDescription.UnknownPskIdentity,
            TLS13AlertDescription.CertificateRequired,
            TLS13AlertDescription.NoApplicationProtocol
        };

        private static readonly byte[] ExpectedDescriptionCodes =
        {
            0, 10, 20, 22, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50,
            51, 70, 71, 80, 86, 90, 109, 110, 112, 113, 115, 116, 120
        };

        private static void AssertGuiIndexMapsToCode(
            int selectedIndex,
            int expectedCode)
        {
            TLS13AlertDescription selection =
                (TLS13AlertDescription)System.Enum.ToObject(
                    typeof(TLS13AlertDescription),
                    selectedIndex);
            TLS13AlertResult result = TLS13AlertBuilder.Build(selection);

            Assert.AreEqual(expectedCode, result.AlertDescriptionCode);
            Assert.AreNotEqual(selectedIndex, result.AlertDescriptionCode);
        }

        private static void AssertRejected(byte[] bytes)
        {
            try
            {
                TLS13AlertBuilder.Parse(bytes);
                Assert.Fail("Expected malformed Alert bytes to be rejected.");
            }
            catch (AssertFailedException)
            {
                throw;
            }
            catch (System.Exception)
            {
            }
        }

        private static void AssertIntegrationRoundTrip(
            TLS13AlertDescription description)
        {
            TLS13AlertResult alert = TLS13AlertBuilder.Build(description);
            byte[] key = new byte[16];
            byte[] iv = new byte[12];

            TLS13RecordResult encrypted = TLS13RecordBuilder.Build(
                TLS13RecordAction.Encrypt,
                TLS13RecordDirection.ClientToServer,
                TLS13RecordInnerContentType.Alert,
                alert.AlertBytes,
                key,
                iv,
                null,
                true,
                0x1301,
                0,
                0);
            TLS13RecordResult decrypted = TLS13RecordBuilder.Build(
                TLS13RecordAction.Decrypt,
                TLS13RecordDirection.ClientToServer,
                TLS13RecordInnerContentType.ApplicationData,
                encrypted.TLSCiphertextBytes,
                key,
                iv,
                null,
                true,
                0x1301,
                0,
                0);
            TLS13AlertResult parsed = TLS13AlertBuilder.Parse(
                decrypted.RecordContentBytes);

            Assert.AreEqual(
                TLS13RecordBuilder.AlertContentType,
                decrypted.RecoveredInnerContentType);
            Assert.AreEqual(0, decrypted.ApplicationDataBytes.Length);
            Assert.AreEqual(
                TLS13AlertBuilder.GetDescriptionCode(description),
                parsed.AlertDescriptionCode);
        }
    }
}
