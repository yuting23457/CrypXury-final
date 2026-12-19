using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.KerberosReplaySimulator
{
    public partial class KerberosReplaySimulatorPresentation : UserControl
    {
        private readonly HashSet<string> tgsCache =
            new HashSet<string>();

        private readonly HashSet<string> serverCache =
            new HashSet<string>();

        private int timeWindow = 300;
        private int replayStage;
        private bool initialized;
        private DateTime authenticatorTime;
        private DateTime simulationTime;
        private string authenticator;

        private bool TgsProtection
        {
            get { return ScenarioBox.SelectedIndex == 1; }
        }

        private bool ServerProtection
        {
            get { return ScenarioBox.SelectedIndex == 2; }
        }

        public KerberosReplaySimulatorPresentation()
        {
            InitializeComponent();
            initialized = true;
            ResetSimulation();
        }

        // Called by the CT2 component when execution starts.
        public void Configure(int seconds)
        {
            timeWindow = seconds;
            ResetSimulation();
        }

        private void ResetSimulation()
        {
            tgsCache.Clear();
            serverCache.Clear();

            authenticator = null;
            replayStage = 0;

            NormalButton.IsEnabled = true;
            ReplayButton.IsEnabled = false;
            NextButton.IsEnabled = false;

            ResetColors();

            ProtectionText.Text =
                "TGS 重送防護：" + (TgsProtection ? "開啟" : "關閉") +
                "　Server 重送防護：" +
                (ServerProtection ? "開啟" : "關閉") +
                "\n兩端時間窗：" + timeWindow + " 秒";

            DataText.Text = "目前尚未產生 Authenticator。";
            ResultText.Text = "準備開始";
            ResultText.Foreground = Brushes.Black;

            ExplanationText.Text =
                "先按「正常認證一次」，建立一份已使用過的認證資料。" +
                "切換情境會清除本輪模擬紀錄。";
        }

        private void ScenarioBox_SelectionChanged(
            object sender,
            SelectionChangedEventArgs e)
        {
            if (initialized)
            {
                ResetSimulation();
            }
        }

        private void NormalButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            // Use a virtual clock anchored to the current UTC time.
            authenticatorTime = DateTime.UtcNow;
            simulationTime = authenticatorTime;

            authenticator =
                "alice|" + authenticatorTime.ToString("yyyyMMddHHmmss");

            // The first valid request is recorded only if protection is on.
            if (TgsProtection)
            {
                tgsCache.Add(authenticator);
            }

            if (ServerProtection)
            {
                serverCache.Add(authenticator);
            }

            ClientBox.Background = Brushes.LightBlue;
            TgsBox.Background = Brushes.LightGreen;
            ServerBox.Background = Brushes.LightGreen;

            UpdateData();

            ResultText.Text = "第一次認證：ACCESS GRANTED";
            ResultText.Foreground = Brushes.DarkGreen;

            ExplanationText.Text =
                "這是 Authenticator A 第一次使用，時間檢查通過。" +
                "開啟重送防護的接收端會把它記入 Cache。" +
                "接著按「重送相同資料」，看看第二次能不能通過。";

            NormalButton.IsEnabled = false;
            ReplayButton.IsEnabled = true;
        }

        private void ReplayButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            // Reuse the same authenticator; do not generate a new timestamp.
            simulationTime = authenticatorTime.AddSeconds(10);
            replayStage = 1;

            ResetColors();
            ClientBox.Background = Brushes.LightBlue;

            UpdateData();

            ResultText.Text = "正在重送 Authenticator A";
            ResultText.Foreground = Brushes.DarkBlue;

            ExplanationText.Text =
                "模擬時間前進 10 秒，但送出的 Authenticator 與第一次完全相同，" +
                "裡面的 Timestamp 也沒有更新。" +
                "你猜這次能通過嗎？按「下一步」先檢查 TGS。";

            ReplayButton.IsEnabled = false;
            NextButton.IsEnabled = true;
        }

        private void NextButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            double difference =
                Math.Abs((simulationTime - authenticatorTime).TotalSeconds);

            if (replayStage == 1)
            {
                if (difference > timeWindow)
                {
                    Reject(
                        TgsBox,
                        "TGS：時間窗檢查失敗",
                        "認證資料與模擬現在時間相差 10 秒，超過 TGS 的 " +
                        timeWindow + " 秒時間窗。" +
                        "這次是因為時間偏差被拒絕，還沒進行重送檢查。");
                    return;
                }

                if (TgsProtection && !tgsCache.Add(authenticator))
                {
                    Reject(
                        TgsBox,
                        "TGS：Replay Attack Detected",
                        "時間窗檢查通過，但 TGS 的 Cache 已經記錄這份認證資料。" +
                        "因此拒絕核發新的服務票證，Server 本次不會收到請求。");
                    return;
                }

                TgsBox.Background = Brushes.LightGreen;
                ResultText.Text = "TGS：通過";
                ResultText.Foreground = Brushes.DarkGreen;

                ExplanationText.Text =
                    "時間窗檢查通過。TGS 的重送防護關閉，略過 Cache 檢查，" +
                    "因此在本次模擬中繼續核發服務票證。" +
                    "按「下一步」，觀察 Server 的判斷。";

                replayStage = 2;
            }
            else if (replayStage == 2)
            {
                if (difference > timeWindow)
                {
                    Reject(
                        ServerBox,
                        "Server：時間窗檢查失敗",
                        "認證資料超過 Server 允許的時間差，拒絕服務存取。");
                    return;
                }

                if (ServerProtection && !serverCache.Add(authenticator))
                {
                    Reject(
                        ServerBox,
                        "Server：Replay Attack Detected",
                        "時間窗檢查通過，但 Server 發現這份認證資料已經使用過。" +
                        "即使 TGS 放行，Server 仍會拒絕這次存取。");
                    return;
                }

                ServerBox.Background = Brushes.LightGreen;
                ResultText.Text = "第二次認證：ACCESS GRANTED";
                ResultText.Foreground = Brushes.DarkGreen;

                ExplanationText.Text =
                    "Server 的時間窗檢查通過，重送防護也關閉，" +
                    "因此相同的認證資料再次被接受。" +
                    "這說明：只檢查時間，擋不住有效時間內的重送。";

                FinishReplay();
            }
        }

        private void Reject(
            Border receiver,
            string result,
            string explanation)
        {
            receiver.Background = Brushes.LightCoral;
            ResultText.Text = result;
            ResultText.Foreground = Brushes.DarkRed;
            ExplanationText.Text = explanation;
            FinishReplay();
        }

        private void FinishReplay()
        {
            replayStage = 0;
            NextButton.IsEnabled = false;
        }

        private void UpdateData()
        {
            double difference =
                Math.Abs((simulationTime - authenticatorTime).TotalSeconds);

            DataText.Text =
                "Authenticator A：" + authenticator +
                "\n模擬現在時間：" +
                simulationTime.ToString("yyyy-MM-dd HH:mm:ss") + " UTC" +
                "\n與認證時間相差：" + difference.ToString("F0") + " 秒";
        }

        private void ResetColors()
        {
            ClientBox.Background = Brushes.LightGray;
            TgsBox.Background = Brushes.LightGray;
            ServerBox.Background = Brushes.LightGray;
        }

        private void ResetButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            ResetSimulation();
        }
    }
}