/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13Alert
{
    [PluginInfo(
        "TLS 1.3 Standard Alert",
        "Build or parse a TLS 1.3 Alert protocol payload",
        "TLS13Alert/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13Alert : ICrypComponent
    {
        private readonly TLS13AlertSettings settings =
            new TLS13AlertSettings();

        private byte[] inputAlertBytes;
        private byte[] alertBytes;
        private int alertLevelCode;
        private int alertDescriptionCode;
        private string alertDescriptionName;
        private bool isClosureAlert;
        private bool isFatalAlert;
        private string alertSummary;

        [PropertyInfo(Direction.InputData,
            "Input Alert Bytes",
            "Two-byte TLS 1.3 Alert payload used when Action is Parse",
            false)]
        public byte[] InputAlertBytes
        {
            get { return inputAlertBytes; }
            set
            {
                inputAlertBytes = Copy(value);
                OnPropertyChanged("InputAlertBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Alert Bytes",
            "Canonical two-byte TLS 1.3 Alert payload",
            false)]
        public byte[] AlertBytes
        {
            get { return alertBytes; }
            private set
            {
                alertBytes = CopyOrEmpty(value);
                OnPropertyChanged("AlertBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Alert Level Code",
            "Received or generated legacy AlertLevel byte",
            false)]
        public int AlertLevelCode
        {
            get { return alertLevelCode; }
            private set
            {
                alertLevelCode = value;
                OnPropertyChanged("AlertLevelCode");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Alert Description Code",
            "TLS 1.3 AlertDescription code",
            false)]
        public int AlertDescriptionCode
        {
            get { return alertDescriptionCode; }
            private set
            {
                alertDescriptionCode = value;
                OnPropertyChanged("AlertDescriptionCode");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Alert Description Name",
            "RFC name or Unknown(code) for the parsed AlertDescription",
            false)]
        public string AlertDescriptionName
        {
            get { return alertDescriptionName; }
            private set
            {
                alertDescriptionName = value ?? "";
                OnPropertyChanged("AlertDescriptionName");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Is Closure Alert",
            "True for close_notify and user_canceled",
            false)]
        public bool IsClosureAlert
        {
            get { return isClosureAlert; }
            private set
            {
                isClosureAlert = value;
                OnPropertyChanged("IsClosureAlert");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Is Fatal Alert",
            "Effective TLS 1.3 severity derived from AlertDescription semantics",
            false)]
        public bool IsFatalAlert
        {
            get { return isFatalAlert; }
            private set
            {
                isFatalAlert = value;
                OnPropertyChanged("IsFatalAlert");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Alert Summary",
            "Educational TLS 1.3 Alert summary",
            false)]
        public string AlertSummary
        {
            get { return alertSummary; }
            private set
            {
                alertSummary = value ?? "";
                OnPropertyChanged("AlertSummary");
            }
        }

        public ISettings Settings
        {
            get { return settings; }
        }

        public UserControl Presentation
        {
            get { return null; }
        }

        public void Execute()
        {
            ProgressChanged(0, 1);

            if (settings.Action == TLS13AlertAction.Parse &&
                inputAlertBytes == null)
            {
                return;
            }

            try
            {
                TLS13AlertResult result =
                    settings.Action == TLS13AlertAction.Build
                        ? TLS13AlertBuilder.Build(settings.AlertDescription)
                        : TLS13AlertBuilder.Parse(inputAlertBytes);

                AlertBytes = result.AlertBytes;
                AlertLevelCode = result.AlertLevelCode;
                AlertDescriptionCode = result.AlertDescriptionCode;
                AlertDescriptionName = result.AlertDescriptionName;
                IsClosureAlert = result.IsClosureAlert;
                IsFatalAlert = result.IsFatalAlert;
                AlertSummary = result.AlertSummary;
                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                AlertSummary =
                    "TLS 1.3 Alert operation failed." + Environment.NewLine +
                    "Error: " + ex.Message;
                GuiLogMessage(
                    "TLS 1.3 Alert operation failed: " + ex.Message,
                    NotificationLevel.Error);
                ProgressChanged(1, 1);
            }
        }

        public void Initialize()
        {
        }

        public void PreExecution()
        {
        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Dispose()
        {
            Clear(inputAlertBytes);
            Clear(alertBytes);
            inputAlertBytes = null;
            alertBytes = null;
            alertDescriptionName = null;
            alertSummary = null;
            alertLevelCode = 0;
            alertDescriptionCode = 0;
            isClosureAlert = false;
            isFatalAlert = false;
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void ResetOutputs()
        {
            AlertBytes = new byte[0];
            AlertLevelCode = 0;
            AlertDescriptionCode = 0;
            AlertDescriptionName = "";
            IsClosureAlert = false;
            IsFatalAlert = false;
            AlertSummary = "";
        }

        private static byte[] Copy(byte[] value)
        {
            if (value == null)
            {
                return null;
            }

            byte[] result = new byte[value.Length];
            Buffer.BlockCopy(value, 0, result, 0, value.Length);
            return result;
        }

        private static byte[] CopyOrEmpty(byte[] value)
        {
            return Copy(value) ?? new byte[0];
        }

        private static void Clear(byte[] value)
        {
            if (value != null)
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(value, max));
        }
    }
}
