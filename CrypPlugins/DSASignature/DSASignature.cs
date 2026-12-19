using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Attributes;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using System.Text;

namespace DSASignature
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("DSASignature.Properties.Resources", "PluginCaption", "PluginTooltip", "DSASignature/userdoc.xml", new[] { "DSASignature/images/signature.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class DSASignature : ICrypComponent
    {
        #region Data Properties

        [PropertyInfo(Direction.InputData, "Private Key x", "Input private key x.")]
        public Org.BouncyCastle.Math.BigInteger PrivateKeyX { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key y", "Input public key y.")]
        public Org.BouncyCastle.Math.BigInteger PublicKeyY { get; set; }

        [PropertyInfo(Direction.InputData, "Prime p", "Input prime number p.")]
        public Org.BouncyCastle.Math.BigInteger PrimeP { get; set; }

        [PropertyInfo(Direction.InputData, "Prime q", "Input prime number q.")]
        public Org.BouncyCastle.Math.BigInteger PrimeQ { get; set; }

        [PropertyInfo(Direction.InputData, "Generator g", "Input generator g.")]
        public Org.BouncyCastle.Math.BigInteger GeneratorG { get; set; }

        [PropertyInfo(Direction.InputData, "Message", "The message to be signed or verified.")]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Signature", "Signature to be verified. This input is used only during verification.")]
        public byte[] InputSignature { get; set; }

        [PropertyInfo(Direction.OutputData, "Signature", "Generated signature.")]
        public byte[] Signature { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification Result", "Result of verification (true/false).")]
        public bool VerificationResult { get; set; }

        #endregion

        #region Settings

        private readonly DSASignatureSettings settings = new DSASignatureSettings();

        public ISettings Settings => settings;

        public System.Windows.Controls.UserControl Presentation => null; // Set to null if no custom control is needed

        #endregion

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        private OperationMode mode;

        public void Execute()
        {
            GuiLogMessage($"Starting execution with parameters: p={PrimeP}, q={PrimeQ}, g={GeneratorG}, message={Message}, mode={settings.OperationMode}", NotificationLevel.Info);

            try
            {
                if (settings.OperationMode == OperationMode.Sign)
                {
                    SignMessage();
                }
                else if (settings.OperationMode == OperationMode.Verify)
                {
                    // Use InputSignature if it is provided for verification
                    if (InputSignature != null)
                    {
                        Signature = (byte[])InputSignature.Clone();
                    }
                    VerifySignature();
                }
                else
                {
                    throw new InvalidOperationException("Invalid operation mode.");
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during execution: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void SignMessage()
        {
            GuiLogMessage($"Signing message with parameters p={PrimeP}, q={PrimeQ}, g={GeneratorG}, private key x={PrivateKeyX}", NotificationLevel.Info);

            try
            {
                if (PrimeP == null || PrimeQ == null || GeneratorG == null || PrivateKeyX == null || string.IsNullOrEmpty(Message))
                {
                    throw new ArgumentException("Parameters p, q, g, x and message must be provided.");
                }

                var dsaParams = new DsaParameters(PrimeP, PrimeQ, GeneratorG);
                var privateKeyParams = new DsaPrivateKeyParameters(PrivateKeyX, dsaParams);

                var dsaSigner = new DsaSigner();
                dsaSigner.Init(true, privateKeyParams);

                var messageBytes = Encoding.UTF8.GetBytes(Message);
                var signature = dsaSigner.GenerateSignature(messageBytes);

                // Convert BigInteger[] to byte[]
                var r = signature[0];
                var s = signature[1];

                var rBytes = r.ToByteArrayUnsigned();
                var sBytes = s.ToByteArrayUnsigned();

                // Ensure r and s are both 32 bytes long
                if (rBytes.Length < 32)
                {
                    var paddedR = new byte[32];
                    Array.Copy(rBytes, 0, paddedR, 32 - rBytes.Length, rBytes.Length);
                    rBytes = paddedR;
                }

                if (sBytes.Length < 32)
                {
                    var paddedS = new byte[32];
                    Array.Copy(sBytes, 0, paddedS, 32 - sBytes.Length, sBytes.Length);
                    sBytes = paddedS;
                }

                Signature = new byte[64];
                Array.Copy(rBytes, 0, Signature, 0, 32);
                Array.Copy(sBytes, 0, Signature, 32, 32);

                OnPropertyChanged(nameof(Signature));

                GuiLogMessage("Message signed successfully.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error signing message: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void VerifySignature()
        {
            GuiLogMessage($"Verifying signature with parameters p={PrimeP}, q={PrimeQ}, g={GeneratorG}, public key y={PublicKeyY}", NotificationLevel.Info);

            try
            {
                if (PrimeP == null || PrimeQ == null || GeneratorG == null || PublicKeyY == null || string.IsNullOrEmpty(Message) || Signature == null || Signature.Length != 64)
                {
                    throw new ArgumentException("Parameters p, q, g, y, message and signature must be provided, and signature must be exactly 64 bytes.");
                }

                var dsaParams = new DsaParameters(PrimeP, PrimeQ, GeneratorG);
                var publicKeyParams = new DsaPublicKeyParameters(PublicKeyY, dsaParams);

                var dsaSigner = new DsaSigner();
                dsaSigner.Init(false, publicKeyParams);

                var messageBytes = Encoding.UTF8.GetBytes(Message);

                // Extract r and s from the signature
                var r = new Org.BouncyCastle.Math.BigInteger(Signature, 0, 32);
                var s = new Org.BouncyCastle.Math.BigInteger(Signature, 32, 32);

                VerificationResult = dsaSigner.VerifySignature(messageBytes, r, s);
                OnPropertyChanged(nameof(VerificationResult));

                GuiLogMessage($"Signature verification {(VerificationResult ? "succeeded" : "failed")}.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error verifying signature: {ex.Message}", NotificationLevel.Error);
            }
        }

        [TaskPane("Sign Message", "Sign the message", null, 1, false, ControlType.ComboBox, new string[] { "ActionList1", "ActionList2" })]
        public void TaskPaneSignMessage()
        {
            settings.OperationMode = OperationMode.Sign;
            Execute();
        }

        [TaskPane("Verify Signature", "Verify the signature", null, 2, false, ControlType.ComboBox, new string[] { "ActionList1", "ActionList2" })]
        public void TaskPaneVerifySignature()
        {
            settings.OperationMode = OperationMode.Verify;
            Execute();
        }

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        public void Dispose() { }
        public void Initialize()
        {
            GuiLogMessage("Initializing with default values.", NotificationLevel.Info);
        }
        public void PostExecution() { }
        public void PreExecution() { }
        public void Stop() { }
        public void WriteOutput(string output, NotificationLevel type) { }
    }

    public enum OperationMode
    {
        Sign,
        Verify
    }
}
