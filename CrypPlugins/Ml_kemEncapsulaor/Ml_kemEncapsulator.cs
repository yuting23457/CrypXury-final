/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Encoders;
namespace CrypTool.Plugins.Ml_kemEncapsulaor
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("Ml_kemEncapsulaor", "", "Ml_kemEncapsulaor/userdoc.xml", new[] { "Ml_kemEncapsulaor/images/encapsulator.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class Ml_kemEncapsulator : ICrypComponent
    {
        #region Private Variables

        // HOWTO: You need to adapt the settings class as well, see the corresponding file.
        private readonly Ml_kemEncapsulatorSettings _settings = new Ml_kemEncapsulatorSettings();

        // ===== AI teaching information =====
        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _outputDataInfo;
        private string _executionResult;

        #endregion

        #region Data Properties

        /// <summary>
        /// HOWTO: Input interface to read the input data. 
        /// You can add more input properties of other type if needed.
        /// </summary>
        [PropertyInfo(Direction.InputData, "PublicKey", "The generated public key.")]
        public byte[] PublicKey { get; set; }

        /// <summary>
        /// HOWTO: Output interface to write the output data.
        /// You can add more output properties ot other type if needed.
        /// </summary>
        [PropertyInfo(Direction.OutputData, "Ciphertext", "cipertext")]
        public byte[] Ciphertext { get; set; }

        [PropertyInfo(Direction.OutputData, "SharedSecret", "SharedKey")]
        public byte[] SharedSecret { get; set; }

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

        #region IPlugin Members

        /// <summary>
        /// Provide plugin-related parameters (per instance) or return null.
        /// </summary>
        public ISettings Settings => _settings;


        /// <summary>
        /// Provide custom presentation to visualize the execution or return null.
        /// </summary>
        public UserControl Presentation
        {
            get { return null; }
        }

        /// <summary>
        /// Called once when workflow execution starts.
        /// </summary>
        public void PreExecution()
        {
            AlgorithmInfo = null;
            InputDataInfo = null;
            ParametersInfo = null;
            OutputDataInfo = null;
            ExecutionResult = null;
        }

        /// <summary>
        /// Called every time this plugin is run in the workflow execution.
        /// </summary>
        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var param = MLKemParameters.ml_kem_512;

                switch (_settings.ML_KEMType)
                {
                    case 0:
                        param = MLKemParameters.ml_kem_512;
                        break;
                    case 1:
                        param = MLKemParameters.ml_kem_768;
                        break;
                    case 2:
                        param = MLKemParameters.ml_kem_1024;
                        break;
                }

         
                if (PublicKey == null)
                {
                    GuiLogMessage("Error: PublicKey is null. Cannot continue.", NotificationLevel.Error);
                    return;
                }

                
                var encapsulator = new MLKemEncapsulator(param);
                encapsulator.Init(MLKemPublicKeyParameters.FromEncoding(param, PublicKey));

                Ciphertext = new byte[encapsulator.EncapsulationLength];
                SharedSecret = new byte[encapsulator.SecretLength];
                
                encapsulator.Encapsulate(Ciphertext, 0, Ciphertext.Length, SharedSecret, 0, SharedSecret.Length);

                // ===== AI teaching information =====

                string algorithmName;

                switch (_settings.ML_KEMType)
                {
                    case 0:
                        algorithmName = "ML-KEM-512";
                        break;

                    case 1:
                        algorithmName = "ML-KEM-768";
                        break;

                    case 2:
                        algorithmName = "ML-KEM-1024";
                        break;

                    default:
                        algorithmName = "ML-KEM-512";
                        break;
                }


                AlgorithmInfo = algorithmName;

                InputDataInfo =
                    $"Public Key received: {PublicKey.Length} bytes";

                ParametersInfo =
                    $"Parameter Set: {algorithmName}; " +
                    $"Public Key Length: {PublicKey.Length} bytes";

                OutputDataInfo =
                    $"KEM Ciphertext generated: {Ciphertext.Length} bytes; " +
                    $"Shared Secret generated: {SharedSecret.Length} bytes";

                ExecutionResult =
                    $"{algorithmName} encapsulation completed successfully. " +
                    $"A KEM ciphertext and shared secret were generated from the public key.";

                GuiLogMessage($"Encapsulation successful. Ciphertext length: {Ciphertext.Length} bytes", NotificationLevel.Info);
                GuiLogMessage($"Shared secret length: {SharedSecret.Length} bytes", NotificationLevel.Debug);

                // Update UI
                OnPropertyChanged(nameof(Ciphertext));
                OnPropertyChanged(nameof(SharedSecret));
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during ML-KEM operation: {ex.Message}", NotificationLevel.Error);
            }
        }

        /// <summary>
        /// Called once after workflow execution has stopped.
        /// </summary>
        public void PostExecution()
        {
        }

        /// <summary>
        /// Triggered time when user clicks stop button.
        /// Shall abort long-running execution.
        /// </summary>
        public void Stop()
        {
        }

        /// <summary>
        /// Called once when plugin is loaded into editor workspace.
        /// </summary>
        public void Initialize()
        {
        }

        /// <summary>
        /// Called once when plugin is removed from editor workspace.
        /// </summary>
        public void Dispose()
        {
        }

        #endregion

        #region Event Handling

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

        #endregion
    }
}
