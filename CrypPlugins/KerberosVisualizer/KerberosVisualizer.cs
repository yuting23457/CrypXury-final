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
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Threading;
using System.Windows.Controls;

namespace CrypTool.Plugins.KerberosVisualizer
{
    [Author(
        "CrypXury",
        "CrypXury",
        "CrypXury",
        "https://cryptool.org")]

    [PluginInfo(
        "Kerberos Visualizer",
        "Interactive Kerberos learning visualizer",
        "KerberosVisualizer/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class KerberosVisualizer : ICrypComponent
    {
        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly KerberosVisualizerSettings settings =
            new KerberosVisualizerSettings();

        public ISettings Settings => settings;

        // ============================================================
        // PRESENTATION
        // ============================================================

        private readonly KerberosVisualizerPresentation presentation =
            new KerberosVisualizerPresentation();

        public UserControl Presentation => presentation;

        // ============================================================
        // INPUTS
        // ============================================================

        private string currentPacket;
        private string step1Data;
        private string step2Data;
        private string step3Data;
        private string step4Data;
        private string step5Data;
        private string step6Data;

        private string step1ClientId;
        private string step1RequestedService;

        private string step2TGT;
        private string step2SessionKey;

        private string step3RequestedService;
        private string step3TGT;
        private string step3Authenticator;

        private string step4ServiceTicket;
        private string step4SessionKey;

        private string step5ServiceTicket;
        private string step5Authenticator;


        [PropertyInfo(
            Direction.InputData,
            "Current Packet",
            "Current Kerberos packet",
            false)]

        public string CurrentPacket
        {
            get => currentPacket;
            set => currentPacket = value;
        }

        [PropertyInfo(
    Direction.InputData,
    "Step 1 Data",
    "Data for Client requesting a Ticket Granting Ticket",
    false)]
        public string Step1Data
        {
            get => step1Data;
            set
            {
                step1Data = value;
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 2 Data",
            "Data returned by the Authentication Server",
            false)]
        public string Step2Data
        {
            get => step2Data;
            set
            {
                step2Data = value;
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 3 Data",
            "Data sent from Client to Ticket Granting Server",
            false)]
        public string Step3Data
        {
            get => step3Data;
            set
            {
                step3Data = value;
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 4 Data",
            "Data returned by the Ticket Granting Server",
            false)]
        public string Step4Data
        {
            get => step4Data;
            set
            {
                step4Data = value;
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 5 Data",
            "Data sent from Client to Server",
            false)]
        public string Step5Data
        {
            get => step5Data;
            set
            {
                step5Data = value;    
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 6 Data",
            "Final authentication result returned by the Server",
            false)]
        public string Step6Data
        {
            get => step6Data;
            set
            {
                step6Data = value;
                if (presentation != null)
                {
                    string data = value;

                    presentation.Dispatcher.BeginInvoke(new Action(() =>
                    {
                        presentation.SetActualData(6, data);
                    }));
                }
            }
        }
        //step1
        [PropertyInfo(
            Direction.InputData,
            "Step 1 Client ID",
            "Client identity sent to the Authentication Server",
            false)]
        public string Step1ClientId
        {
            get => step1ClientId;
            set
            {
                step1ClientId = value;
                UpdateStep1ActualData();
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 1 Requested Service",
            "Requested service sent to the Authentication Server",
            false)]
        public string Step1RequestedService
        {
            get => step1RequestedService;
            set
            {
                step1RequestedService = value;
                UpdateStep1ActualData();
            }
        }

        //step2
        [PropertyInfo(
            Direction.InputData,
            "Step 2 TGT",
            "TGT plaintext generated by the Authentication Server",
            false)]
        public string Step2TGT
        {
            get => step2TGT;
            set
            {
                step2TGT = value;
                UpdateStep2ActualData();
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 2 Session Key",
            "Session key generated by the Authentication Server",
            false)]
        public string Step2SessionKey
        {
            get => step2SessionKey;
            set
            {
                step2SessionKey = value;
                UpdateStep2ActualData();
            }
        }
        //step3
        [PropertyInfo(
            Direction.InputData,
            "Step 3 Requested Service",
            "Service requested by the Client from the Ticket Granting Server",
            false)]
        public string Step3RequestedService
        {
            get => step3RequestedService;
            set
            {
                step3RequestedService = value;
                UpdateStep3ActualData();
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 3 TGT",
            "Ticket Granting Ticket sent to the Ticket Granting Server",
            false)]
        public string Step3TGT
        {
            get => step3TGT;
            set
            {
                step3TGT = value;
                UpdateStep3ActualData();
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 3 Authenticator",
            "Authenticator generated by the Client",
            false)]
        public string Step3Authenticator
        {
            get => step3Authenticator;
            set
            {
                step3Authenticator = value;
                UpdateStep3ActualData();
            }
        }

        //step4
        [PropertyInfo(
            Direction.InputData,
            "Step 4 Service Ticket",
            "Service Ticket generated by the Ticket Granting Server",
            false)]
        public string Step4ServiceTicket
        {
            get => step4ServiceTicket;
            set
            {
                step4ServiceTicket = value;
                UpdateStep4ActualData();
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 4 Session Key",
            "Service session key generated by the Ticket Granting Server",
            false)]
        public string Step4SessionKey
        {
            get => step4SessionKey;
            set
            {
                step4SessionKey = value;
                UpdateStep4ActualData();
            }
        }

        
        //step5
        [PropertyInfo(
            Direction.InputData,
            "Step 5 Service Ticket",
            "Service Ticket sent to the Server",
            false)]
        public string Step5ServiceTicket
        {
            get => step5ServiceTicket;
            set
            {
                step5ServiceTicket = value;
                UpdateStep5ActualData();
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Step 5 Authenticator",
            "Authenticator sent by the Client to the Server",
            false)]
        public string Step5Authenticator
        {
            get => step5Authenticator;
            set
            {
                step5Authenticator = value;
                UpdateStep5ActualData();
            }
        }

        //update
        private void UpdateStep1ActualData()
        {
            string data =
                "Client ID:\n" +
                (string.IsNullOrEmpty(step1ClientId) ? "(No data)" : step1ClientId) +

                "\n\nRequested Service:\n" +
                (string.IsNullOrEmpty(step1RequestedService) ? "(No data)" : step1RequestedService);

            if (presentation != null)
            {
                presentation.Dispatcher.BeginInvoke(new Action(() =>
                {
                    presentation.SetActualData(1, data);
                }));
            }
        }

        private void UpdateStep2ActualData()
        {
            string data =
                "TGT Plaintext:\n" +
                (string.IsNullOrEmpty(step2TGT) ? "(No data)" : step2TGT) +
                "\n\nSession Key:\n" +
                (string.IsNullOrEmpty(step2SessionKey) ? "(No data)" : step2SessionKey);

            if (presentation != null)
            {
                presentation.Dispatcher.BeginInvoke(new Action(() =>
                {
                    presentation.SetActualData(2, data);
                }));
            }
        }

        private void UpdateStep3ActualData()
        {
            string authenticatorTimestamp = "(No data)";

            if (!string.IsNullOrEmpty(step3Authenticator))
            {
                string[] authParts =
                    step3Authenticator
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Split('|');

                if (authParts.Length >= 2)
                {
                    string rawTimestamp = authParts[1];

                    DateTime parsedTime;

                    if (DateTime.TryParseExact(
                        rawTimestamp,
                        "yyyyMMddHHmmss",
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal |
                        System.Globalization.DateTimeStyles.AdjustToUniversal,
                        out parsedTime))
                    {
                        authenticatorTimestamp =
                            parsedTime.ToString("yyyy-MM-dd HH:mm:ss") + " UTC";
                    }
                    else
                    {
                        authenticatorTimestamp = rawTimestamp;
                    }
                }
            }

            string data =
                "Requested Service:\n" +
                (string.IsNullOrEmpty(step3RequestedService) ? "(No data)" : step3RequestedService) +

                "\n\nTGT:\n" +
                (string.IsNullOrEmpty(step3TGT) ? "(No data)" : step3TGT) +

                "\n\nAuthenticator:\n" +
                (string.IsNullOrEmpty(step3Authenticator) ? "(No data)" : step3Authenticator) +

                "\n\nAuthenticator Timestamp:\n" +
                authenticatorTimestamp;

            if (presentation != null)
            {
                presentation.Dispatcher.BeginInvoke(new Action(() =>
                {
                    presentation.SetActualData(3, data);
                }));
            }
        }

        private void UpdateStep4ActualData()
        {
            string data =
                "Service Ticket:\n" +
                (string.IsNullOrEmpty(step4ServiceTicket) ? "(No data)" : step4ServiceTicket) +
                "\n\nService Session Key:\n" +
                (string.IsNullOrEmpty(step4SessionKey) ? "(No data)" : step4SessionKey);

            if (presentation != null)
            {
                presentation.Dispatcher.BeginInvoke(new Action(() =>
                {
                    presentation.SetActualData(4, data);
                }));
            }
        }

        private void UpdateStep5ActualData()
        {
            string data =
                "Service Ticket:\n" +
                (string.IsNullOrEmpty(step5ServiceTicket) ? "(No data)" : step5ServiceTicket) +

                "\n\nAuthenticator:\n" +
                (string.IsNullOrEmpty(step5Authenticator) ? "(No data)" : step5Authenticator);

            if (presentation != null)
            {
                presentation.Dispatcher.BeginInvoke(new Action(() =>
                {
                    presentation.SetActualData(5, data);
                }));
            }
        }

        // ============================================================
        // EXECUTE
        // ============================================================

        public void Execute()
        {
            
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event StatusChangedEventHandler
            OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler
            PropertyChanged;

        // ============================================================
        // REQUIRED
        // ============================================================

        public void Initialize()
        {

        }

        public void Dispose()
        {

        }

        public void Stop()
        {

        }

        public void PreExecution()
        {

        }

        public void PostExecution()
        {

        }
    }
}