using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.ML_DSA_verify
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML_DSA Verify", "Verifies a digital signature using ML-DSA", "ML_DSA/userdoc.xml", new[] { "ML_DSA verify/Images/ml-dsa.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ML_DSA_Verify : ICrypComponent
    {
        // ===== AI teaching information =====
        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _outputDataInfo;
        private string _executionResult;
        #region Properties

        [PropertyInfo(Direction.InputData, "Message", "Original message that was signed")]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Signature", "Signature in Hex or Base64 format")]
        public string SignatureInput { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key", "Public key in Hex or Base64 format")]
        public string PublicKeyInput { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification Result", "True if the signature is valid")]
        public bool VerificationResult { get; set; }

        // ===== AI teaching outputs =====

        [PropertyInfo(
            Direction.OutputData,
            "Algorithm",
            "Algorithm information for AI teaching.")]
        public string AlgorithmInfo
        {
            get => _algorithmInfo;
            private set
            {
                _algorithmInfo = value;
                OnPropertyChanged(nameof(AlgorithmInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Input Data",
            "Input information for AI teaching.")]
        public string InputDataInfo
        {
            get => _inputDataInfo;
            private set
            {
                _inputDataInfo = value;
                OnPropertyChanged(nameof(InputDataInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Parameters",
            "Parameter information for AI teaching.")]
        public string ParametersInfo
        {
            get => _parametersInfo;
            private set
            {
                _parametersInfo = value;
                OnPropertyChanged(nameof(ParametersInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Output Data",
            "Output information for AI teaching.")]
        public string OutputDataInfo
        {
            get => _outputDataInfo;
            private set
            {
                _outputDataInfo = value;
                OnPropertyChanged(nameof(OutputDataInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Execution Result",
            "Execution result for AI teaching.")]
        public string ExecutionResult
        {
            get => _executionResult;
            private set
            {
                _executionResult = value;
                OnPropertyChanged(nameof(ExecutionResult));
            }
        }

        #endregion

        public ISettings Settings => null;
        public UserControl Presentation => null;
        public void PreExecution() 
        {
            AlgorithmInfo = null;
            InputDataInfo = null;
            ParametersInfo = null;
            OutputDataInfo = null;
            ExecutionResult = null;
        }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var data = Encoding.UTF8.GetBytes(Message);

                byte[] signature = DecodeString(SignatureInput);
                byte[] pubKeyBytes = DecodeString(PublicKeyInput);

                var pubKey = (MLDsaPublicKeyParameters)PublicKeyFactory.CreateKey(pubKeyBytes);
                var param = pubKey.Parameters;

                var verifier = new MLDsaSigner(param, deterministic: true);
                verifier.Init(false, pubKey);
                verifier.BlockUpdate(data, 0, data.Length);
                VerificationResult = verifier.VerifySignature(signature);

                // AI teaching information
                string algorithmName;

                if (param == MLDsaParameters.ml_dsa_65)
                {
                    algorithmName = "ML-DSA-65";
                }
                else if (param == MLDsaParameters.ml_dsa_87)
                {
                    algorithmName = "ML-DSA-87";
                }
                else
                {
                    algorithmName = "ML-DSA-44";
                }

                AlgorithmInfo =
                    algorithmName;

                InputDataInfo =
                    $"Template Flow: Key Generation followed by Signing and Verification; " +
                    $"Message: {Message}; " +
                    $"Message Length: {data.Length} bytes; " +
                    $"Public Key used for Verification: {pubKeyBytes.Length} bytes; " +
                    $"Digital Signature received from Signing: {signature.Length} bytes";

                ParametersInfo =
                    $"Parameter Set: {algorithmName}; " +
                    $"Message Encoding: UTF-8; " +
                    $"Signature Verification uses the public key";

                OutputDataInfo =
                    $"Verification Result: {VerificationResult}";

                ExecutionResult =
                    VerificationResult
                    ? $"{algorithmName} complete digital signature workflow completed successfully. " +
                      $"The message was signed using the private key, and the resulting digital signature " +
                      $"was successfully verified using the corresponding public key."
                    : $"{algorithmName} signature verification completed with result False. " +
                      $"The provided signature could not be successfully verified for the current message " +
                      $"and public key.";

                OnPropertyChanged(nameof(VerificationResult));
                GuiLogMessage($"Signature verification result: {VerificationResult}", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Verification failed: {ex.Message}", NotificationLevel.Error);
                VerificationResult = false;
                OnPropertyChanged(nameof(VerificationResult));
            }
            ProgressChanged(1, 1);
        }

        /// <summary>
        /// 嘗試判斷字串是 Hex 還是 Base64，自動解碼成 byte[]
        /// </summary>
        private byte[] DecodeString(string input)
        {
            // 假設：Hex 只會有 0-9 a-f A-F，且長度為偶數
            bool isHex = input.Length % 2 == 0 && System.Text.RegularExpressions.Regex.IsMatch(input, @"\A\b[0-9a-fA-F]+\b\Z");

            if (isHex)
            {
                return Org.BouncyCastle.Utilities.Encoders.Hex.Decode(input);
            }
            else
            {
                return Convert.FromBase64String(input);
            }
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
    }
}
