#!/usr/bin/env python3
"""Instrument only original offline-profile/UI entry and storage status markers.

The original code remains authoritative. No account data, pointers, arguments,
gamertags, keys, credentials or package contents are logged.
"""
import argparse
import collections
import json
import re
from pathlib import Path
from prepare_recompilation import ROOT
from stage_metro_profile_modules import SPECS

# Independently joined original XAM export addresses (run 46026155953).
EXPORTS={
    "XamContentAggregateCreateEnumerator":0x816EEDB8,
    "XamContentCreateDeviceEnumerator":0x816EEE58,
    "XamContentCreateEnumerator":0x816EFE38,
    "XamContentCreateEnumeratorInternal":0x816EECF8,
    "XamContentGetDefaultDevice":0x816EF1B0,
    "XamContentGetDeviceData":0x816EEF60,
    "XamContentGetDeviceName":0x816EF0E0,
    "XamContentGetDeviceState":0x816EEEF8,
    "XamContentGetDeviceVolumePath":0x816EF218,
    "XamContentGetLocalizedDeviceData":0x816EF020,
    "XamContentResolve":0x816EE8C0,
    "XamContentResolveInternal":0x816EE8E0,
    "XamEnumerate":0x816F1070,
    "XamGetCachedGamerTagW":0x81690800,
    "XamNotifyCreateListener":0x816A9378,
    "XamNotifyCreateListenerInternal":0x816A8E50,
    "XamNotifyCreateListenerRangeInternal":0x816A8BF8,
    "XamProfileClose":0x816D7898,
    "XamProfileCreateEnumerator":0x816DB860,
    "XamProfileEnumerate":0x816D7860,
    "XamProfileGetLocalTitleCount":0x816B1CF8,
    "XamProfileOpen":0x816DBC60,
    "XamShowCreateProfileUI":0x816C5A78,
    "XamShowDeviceSelectorUI":0x816C5300,
    "XamShowKeyboardUI":0x816C1F38,
    "XamShowSigninUI":0x816C3CD8,
    "XamShowSigninUIEx":0x816C1A18,
    "XamShowSigninUIp":0x816C19C8,
    "XamUserCreateAchievementEnumerator":0x81670190,
    "XamUserCreateTitlesPlayedEnumerator":0x81670460,
    "XamUserGetDeviceId":0x816D85C8,
    "XamUserGetGamerTag":0x816D86A8,
    "XamUserGetIndexFromXUID":0x816D8698,
    "XamUserGetName":0x816DD040,
    "XamUserGetSigninInfo":0x816DDB20,
    "XamUserGetSigninState":0x816DD118,
    "XamUserGetUserFlags":0x816DAB28,
    "XamUserGetXUID":0x816D8590,
    "XamUserReadProfileSettings":0x816B1F28,
    "XamUserReadProfileSettingsEx":0x816B16A8,
    "XamUserReadUserPreference":0x816B1F68,
}
# Verify these actual original call/continuation pairs in storage audit.
STORAGE_CALLS={
    0x81680A74:"StfsCreateDevice",
    0x816871B8:"StfsCreateDevice",
    0x8192B598:"StfsCreateDevice",
    0x8167C1F4:"StfsControlDevice",
    0x8167C678:"StfsControlDevice",
    0x8167C7EC:"StfsControlDevice",
    0x81680EA4:"StfsControlDevice",
    0x81680EB4:"StfsControlDevice",
    0x81680ECC:"StfsControlDevice",
    0x81680F64:"StfsControlDevice",
    0x81680FA4:"StfsControlDevice",
    0x8192B5D0:"StfsControlDevice",
    0x8192BDDC:"StfsControlDevice",
    0x8192BDEC:"StfsControlDevice",
    0x8192BE18:"StfsControlDevice",
    0x8192BE8C:"StfsControlDevice",
    0x8192BE9C:"StfsControlDevice",
    0x816B255C:"IoCreateDevice",
    0x81680E2C:"IoDeleteDevice",
    0x81681124:"IoDeleteDevice",
    0x816B26C8:"IoDeleteDevice",
    0x8167EB90:"DrvGetContentStorageNotification",
    0x8167ED40:"DrvGetContentStorageNotification",
    0x8167EE34:"DrvSetContentStorageCallback",
}
STATUS={"StfsCreateDevice","StfsControlDevice","IoCreateDevice","DrvGetContentStorageNotification"}
STFS_RESULTS={pc+4 for pc,name in STORAGE_CALLS.items() if name in ("StfsCreateDevice","StfsControlDevice")}
SIGNIN_RETURN=0x816DD1E0
ENUMERATION_RESULTS={
    0x816DB8A8:("XamProfileCreateEnumerator","allocate"),
    0x816DB8F4:("XamProfileCreateEnumerator","initialize"),
    0x816DB934:("XamProfileCreateEnumerator","return"),
    0x816D7888:("XamProfileEnumerate","return"),
    0x816F0FBC:("XamProfileCreateEnumerator","create_object"),
    0x816F1008:("XamProfileCreateEnumerator","insert_object"),
}
PROFILE_OBJECT_RESULTS={0x816F0FBC,0x816F1008}
MARKER=re.compile(r"^(\s*)// METRO_GUEST_PC ([0-9A-Fa-f]{8})\s*$")
STAMP="/* METRO_PROFILE_TRACE_INSERTED */"

# Keyboard (vk.xex) message-filter lifecycle, named from the vk.dll 2013-09-06
# reference build (analysis/vk_17559/reference_names.tsv). CLargeButtonNavHelper::
# Init (917D93D8) installs an XUI message filter (previous filter returned into r3
# at 917D9478); its deleting destructor (917D63D0) restores it; the filter
# _ControlNavigateFilter (917D7D68) chains to the previous one (917D7E2C).
# CKeyboardControlScene::OnInit (917D9600) creates the helper. CVKApp::OnSysUnload
# (917DEE78) completes the caller's request (917DEECC). Only code addresses and
# object identities are logged, never message contents or account data.
FILTER_TRACE={
    "generated_vk":{0x917D93D8:("CLargeButtonNavHelper::Init","entry",("r3","r13")),
                    0x917D9478:("CLargeButtonNavHelper::Init","previous",("r3","r31")),
                    0x917D63D0:("CLargeButtonNavHelper::~","entry",("r3","r13")),
                    0x917D9600:("CKeyboardControlScene::OnInit","entry",("r3","r13","lr")),
                    0x917DE620:("vk_917DE620","entry",("r3","r13","lr")),
                    0x917D7D68:("CLargeButtonNavHelper::_ControlNavigateFilter","entry",("r3","r4","r5")),
                    0x917D7E2C:("CLargeButtonNavHelper::_ControlNavigateFilter","chain",("r11","r3","r4")),
                    0x917DEE78:("CVKApp::OnSysUnload","entry",("r3",)),
                    0x917DEECC:("CVKApp::OnSysUnload","complete",("r3","r4","r5")),
                    0x917DEF40:("CVKApp::OnSysUpdateFrame","entry",("r3",)),
                    0x917DDED8:("CKeyboardControlScene::OnTimer","entry",("r3",))},
    "generated_xam":{0x817ACA80:("XuiSetMessageFilter","entry",("r3","lr")),
                     0x816A2588:("XMsgCompleteIORequest","entry",("r3","r4","r5","lr")),
                     0x816C8890:("XamAppUnloadSelf","entry",("lr",)),
                     0x816DC468:("XamProfileCreate","entry",("lr","r13")),
                     # Sign-in after creation: XamUserLogon (export 0x20B) and XamUserLogonEx (0x224).
                     0x8199C630:("XamUserLogon","entry",("r4","r5","lr")),
                     0x8199E3E0:("XamUserLogonEx","entry",("r4","r5","r6","lr")),
                     # XamUserLogonEx turns the logon flags (r26) into offline and machine-
                     # account only (| 0x81) when the counter-measure query (target r11 at
                     # 8199E618, 64-bit answer r3 at 8199E620) is nonzero; the flags kept for
                     # the task are r26 at 8199EB40. XamGetActiveCounterMeasures (816BAEC0)
                     # ANDs the detected (r3 at 816BAED4) and activated (r3 at 816BAEDC) masks.
                     0x8199E618:("XamUserLogonEx","counter_query",("r11","r26")),
                     0x8199E620:("XamUserLogonEx","counter_measures",("r3",)),
                     0x8199EB40:("XamUserLogonEx","task_flags",("r26",)),
                     0x816BAED4:("XamGetActiveCounterMeasures","detected",("r3",)),
                     0x816BAEDC:("XamGetActiveCounterMeasures","activated",("r3",)),
                     # XNet bring-up on the hosted Ethernet adapter, joined through the retail
                     # NIC import callers: IpStart (8174E360) runs EnetStart, whose BaseStart
                     # (81749A80) attaches; IpHandleLinkStateChange (8174CC40) compares the
                     # NicGetLinkState answer (r3) with the last state (r11 at 8174CC6C) and
                     # calls IpConfig (8175E098); BaseNicXmit (81749390) transmits.
                     0x8174E360:("XNet::IpStart","entry",("r3","lr")),
                     0x8174CC40:("XNet::IpHandleLinkStateChange","entry",("r3","r4","lr")),
                     0x8174CC6C:("XNet::IpHandleLinkStateChange","compare",("r3","r11")),
                     0x8175E098:("XNet::IpConfig","entry",("r3","r5","lr")),
                     0x81749390:("XNet::BaseNicXmit","entry",("r3","lr")),
                     # DHCP: the state setter (8175D8E8, state in r4, retry in r5) that IpConfig
                     # ends with, and the DHCP message builder (8175C948, the only code that
                     # loads the 0x63825363 cookie besides the receive path 8175E738).
                     0x8175D8E8:("XNet::IpDhcpSetState","entry",("r4","r5","lr")),
                     0x8175C948:("XNet::IpXmitDhcp","entry",("r3","r4","lr")),
                     0x8175E738:("XNet::IpRecvDhcp","entry",("r3","lr")),
                     # The original logon task (retail 8199C838, XamUserLogonTaskProc in the 2015
                     # reference) starts the Live logon through a vtable call (+0x40, target in
                     # r11 at 8199D524), waits for it (+0x4C, result r3 at 8199D55C) and keeps
                     # the logon result in r31 (8199D5D8) before mapping it to user errors.
                     # The system app slot (81AA2188): with an app loaded, the Guide button
                     # unloads the app stack (XamAppUnloadStackEx via 816CAF08 at 816F0D1C)
                     # instead of showing the Guide (_ShowHudApp at 816F0D40). Requests
                     # (XamAppRequestLoadEx 816CAC60, the app at r28 stored 816CAD48), the
                     # load (816CDA18: app r30, status r29) and the UI thread's writes of the
                     # slot (816CE3FC r28, 816CE4D4 r23).
                     0x816CAC60:("XamAppRequestLoadEx","entry",("r3","lr")),
                     0x816CAD48:("XamAppRequestLoadEx","accepted",("r28",)),
                     0x816CDA18:("XamAppLoad","loaded",("r30","r29")),
                     0x816CE3FC:("XamUIThread","app_slot",("r28",)),
                     0x816CE4D4:("XamUIThread","app_slot_clear",("r23",)),
                     0x8199C838:("XamUserLogonTaskProc","entry",("r3","lr")),
                     0x8199D524:("XamUserLogonTaskProc","logon_start",("r11","r6")),
                     0x8199D55C:("XamUserLogonTaskProc","logon_wait",("r3",)),
                     0x8199D5D8:("XamUserLogonTaskProc","logon_result",("r31",)),
                     # Paths that end the task before the Live logon starts: the first
                     # status call (r3 at 8199D248), the go/no-go pair (r17, r14 at
                     # 8199D2D8), the per-user prelogon check 8199C310 (r3 at 8199D480)
                     # and the untrusted-user branch (8199D7B8).
                     # The two console checks that make the task offline only (| 0x81):
                     # "MUN not accepted" (method target r11 at 8199CBEC, status r3 at
                     # 8199CBF4, flags r11 at 8199CC00 needing 0x4) and "Live access not
                     # allowed" (target r11 at 8199CC30, status r3 at 8199CC38, byte r11 at
                     # 8199CC44).
                     0x8199CBEC:("XamUserLogonTaskProc","mun_query",("r11",)),
                     0x8199CBF4:("XamUserLogonTaskProc","mun_status",("r3",)),
                     0x8199CC00:("XamUserLogonTaskProc","mun_flags",("r11",)),
                     0x8199CC30:("XamUserLogonTaskProc","access_query",("r11",)),
                     0x8199CC38:("XamUserLogonTaskProc","access_status",("r3",)),
                     0x8199CC44:("XamUserLogonTaskProc","access_byte",("r11",)),
                     # The title the Live logon is for (XNET_LOGON_TITLE at 0x1A0(r1)): the
                     # getter (target r11 at 8199D3AC) and its first word, the title ID read
                     # back at 8199D408 (r10 is 0x1A4(r1); r11 holds the task flags).
                     0x8199D3AC:("XamUserLogonTaskProc","title_query",("r11","r3")),
                     0x8199D408:("XamUserLogonTaskProc","title",("r10",)),
                     # XNet's cached ticket checks (retail 81733F68 for the combined ticket,
                     # 81734080 for a service ticket) that answer 0x80150007: the start time
                     # against 2006 and the end time, the service and address counts, the
                     # per-user XUIDs, and the failing exits.
                     0x81733F84:("XNetValidateCombinedTicket","times",("r11","r10")),
                     0x81733FE8:("XNetValidateCombinedTicket","users",("r7","r31")),
                     0x81733FFC:("XNetValidateCombinedTicket","user_xuid",("r10","r8")),
                     0x81733F8C:("XNetValidateCombinedTicket","refused",("r11",)),
                     0x817340A0:("XNetValidateServiceTicket","start",("r11","r10")),
                     0x817340B8:("XNetValidateServiceTicket","end",("r11","r10")),
                     0x817340C4:("XNetValidateServiceTicket","services",("r11",)),
                     0x8173411C:("XNetValidateServiceTicket","users",("r7","r31")),
                     0x81734130:("XNetValidateServiceTicket","user_xuid",("r10","r8")),
                     0x817341A8:("XNetValidateServiceTicket","floken",("r11",)),
                     0x817340A8:("XNetValidateServiceTicket","refused",("r11",)),
                     # XNet's single-ticket step (retail 81735CC8) asks the messenger app for a
                     # Windows Live ticket (81860DD0, service MBI) for each user: its answer
                     # (r3 at 81735E40, 0x800703E5 when pending) and the user index (r27).
                     0x81735E40:("XNetGetSingleTicket","wlid_request",("r3","r27")),
                     # The security gateway step: the XNet logon status the logon task maps
                     # (r3 at 81734E2C; 0 means the gateway logon never started), XNet's key
                     # exchange transmit (81751AF0) and its console-to-gateway form (8174EAD8).
                     0x81734E2C:("XNetLogonStatus","gateway",("r3",)),
                     0x81751AF0:("XNet::IpXmitKeyEx","entry",("r3","r4","r5")),
                     0x8174EAD8:("XNet::IpXmitKeyExXbToSg","entry",("r4","r5")),
                     # The gateway's answer (IpRecvKeyExSgToXb, retail 81752AF8): its
                     # Diffie-Hellman check (r3 at 81752BD8, 0 usable) and the AP-REP subkey
                     # HMAC check (r3 at 81752CC4, nonzero verified).
                     0x81752AF8:("XNet::IpRecvKeyExSgToXb","entry",("r4","r5","r6")),
                     0x81752BD8:("XNet::IpRecvKeyExSgToXb","dh_invalid",("r3",)),
                     0x81752CC4:("XNet::IpRecvKeyExSgToXb","hmac_verified",("r3",)),
                     # Secure datagrams from the gateway (retail IpRecvXsp 817551E0): entry
                     # (XSP header r6, length r7), the HMAC check under the 0x58 key (r3 at
                     # 81755824, nonzero verified) and the hand-off to TCP (81755C74).
                     0x817551E0:("XNet::IpRecvXsp","entry",("r6","r7")),
                     0x81755824:("XNet::IpRecvXsp","hmac_verified",("r3",)),
                     0x81755C74:("XNet::IpRecvXsp","tcp",("r6","r7")),
                     # System software: the package manager hears of a device (OnDeviceAdd
                     # 816E91B8: type r5, path r6), looks for the authoritative manifest
                     # (816EB760), mounts each device's system extended partition (result r3
                     # at 816EB7F8, zero mounted) and loads its system.manifest (816EB848,
                     # nonzero loaded).
                     0x816E91B8:("XamPackageManager::OnDeviceAdd","entry",("r4","r5","r6")),
                     0x816EB760:("XamPackageManager::LocateAuthoritativeManifest","entry",("r4",)),
                     0x816EB7F8:("XamPackageManager::LocateAuthoritativeManifest","sep_mount",("r3",)),
                     0x816EB848:("XamPackageManager::LocateAuthoritativeManifest","manifest",("r3",)),
                     # A loaded manifest: the system version it expects (r11) against the
                     # console's (r18) at 816EB868, and ValidateManifestPackages (816EB8E8,
                     # nonzero valid).
                     0x816EB868:("XamPackageManager::LocateAuthoritativeManifest","system_version",("r11","r18")),
                     0x816EB8E8:("XamPackageManager::LocateAuthoritativeManifest","packages_valid",("r3",)),
                     0x816EDDD4:("XamUpdateManifest::ScanPackagesOnDevice","item_failed",("r3","r27")),
                     0x816EF870:("XamContentOpenPackageFile","entry",("r3","r4")),
                     # What CheckStoragePackageTask asks: the current system software device
                     # (0xA4, r11 at 816E96E4; zero means no authoritative manifest).
                     0x816E96E4:("XamPackageManager::GetAuthoritativeManifestRevision","device",("r11",)),
                     # Who returns the console to firmware (HalReturnToFirmware call sites in
                     # 816D0FC8, the package manager's 816E8CC8 message box and 816EA890 device
                     # removal, and 81856870), and the loader's title-process termination
                     # (8169E5D8, 816A0070).
                     # A system module load failure reaching the package manager (816E9950:
                     # path r4, status r5), which queues it for removal and reboot.
                     0x816E9950:("XamPackageManager::QueueLoadFailure","entry",("r4","r5")),
                     0x816D0FC8:("XamReboot_816D0FC8","entry",("r3","lr")),
                     0x816D10C4:("XamReboot_816D0FC8","reboot",("r3",)),
                     0x816E8CC8:("XamPackageManager::RebootWithMessage","entry",("r3","lr")),
                     0x816EA890:("XamPackageManager::RemoveDevice","entry",("r3","r4","r5","lr")),
                     0x816EAA5C:("XamPackageManager::RemoveDevice","reboot",("r3",)),
                     0x81856870:("XamReboot_81856870","entry",("r3","r4","lr")),
                     0x8169E5D8:("XamLoader_8169E5D8","entry",("r3","r4","lr")),
                     0x816A0070:("XamLoader_816A0070","entry",("r3","r4","lr")),
                     # The system online manifest check: the Live Hive's SOMRevision (r3)
                     # against the console's own (r30) at 8168BFE0.
                     0x8168BFE0:("XamUpdate::CheckSOMRevision","compare",("r3","r30")),
                     # The logon's manifest refresh: the request to app FE (message 25200,
                     # result r3 at 8168BD60), and the SOM check's own result (r29 at 8168C110,
                     # update needed in the word r31 points to).
                     0x8168BD60:("XampDemandUpdateRefreshManifestDuringLogon","request",("r3",)),
                     0x8168C110:("XamUpdate::CheckSOMRevision","result",("r29","r31")),
                     # The refresh task (8168D070) then loads the cached online manifest
                     # (8168C280, result r3 at 8168D144) or downloads it (8168CC38, r3 at
                     # 8168D158).
                     0x8168D144:("XamUpdate::RefreshOnlineManifest","cached",("r3",)),
                     0x8168D158:("XamUpdate::RefreshOnlineManifest","download",("r3",)),
                     0x8199D248:("XamUserLogonTaskProc","status",("r3",)),
                     0x8199D2D8:("XamUserLogonTaskProc","go",("r17","r14")),
                     0x8199D480:("XamUserLogonTaskProc","prelogon",("r3",)),
                     # Inside the prelogon check 8199C310 (E_FAIL until a step succeeds): the
                     # Live service object's state (r3 at 8199C3B0; below zero or 0x001510F1
                     # waits), the wait's answer (r3 at 8199C488) and the status taken when it
                     # does not end (r3 at 8199C4A8), the per-user XUID query (r3 at 8199C42C)
                     # and the logon request (8199BB18, r3 at 8199C528).
                     # The TLS client's server-certificate check (81955E38): the chain walk's
                     # answer (r3 at 81955EAC), whether it reached a trusted root and whether the
                     # certificates are in date (the words at r1+0x50, r1+0x54 read at the same
                     # point), and the check's result (r31 at 81955F84; 0x80090325 untrusted
                     # root, 0x80090328 expired, 0x80090322 wrong name).
                     # The handshake's Certificate handler (8195FB40): the credential flags
                     # (r11 at 8195FC14; 0x2000/0x8000 walk the chain to a root in the store),
                     # the root walk's answer (r3 at 8195FC30), the name-only check's answer
                     # (r3 at 8195FC60) and the handler's result (r29 at 8195FDF8).
                     # The member's Windows Live credentials: the load handler's user index
                     # and in-memory flags (r10 at 816DF1A8, r11 at 816DF1B0; 0x8 preset
                     # credentials), and XamUserLogonEx's view of the preset (r9 at 8199E8EC)
                     # and its check of the preset XUID (r3 at 8199E914).
                     0x816DF1A8:("XamProfileLoadWindowsLiveCredentials","user",("r10",)),
                     0x816DF1B0:("XamProfileLoadWindowsLiveCredentials","flags",("r11",)),
                     0x8199E8EC:("XamUserLogonEx","preset_flags",("r9",)),
                     0x8199E914:("XamUserLogonEx","preset_check",("r3",)),
                     0x8195FC14:("Schannel::ServerCertificate","flags",("r11",)),
                     0x8195FC30:("Schannel::ServerCertificate","root_walk",("r3",)),
                     0x8195FC60:("Schannel::ServerCertificate","name_check",("r3",)),
                     0x8195FDF8:("Schannel::ServerCertificate","result",("r29",)),
                     0x81955EAC:("Schannel::VerifyServerCertificate","chain",("r3",)),
                     0x81955F84:("Schannel::VerifyServerCertificate","result",("r31",)),
                     0x8199C3B0:("XamUserLogonTaskProc::Prelogon","state",("r3",)),
                     0x8199C488:("XamUserLogonTaskProc::Prelogon","wait",("r3",)),
                     0x8199C4A8:("XamUserLogonTaskProc::Prelogon","wait_status",("r3",)),
                     0x8199C42C:("XamUserLogonTaskProc::Prelogon","xuid",("r3",)),
                     0x8199C528:("XamUserLogonTaskProc::Prelogon","request",("r3",)),
                     0x8199D7B8:("XamUserLogonTaskProc","untrusted",("r31",)),
                     # The per-user loop that counts users needing a Live logon: the user's
                     # XUID against the guest base (r11, r19 at 8199CF80), the user flags
                     # it requires (r10 at 8199D0D8), the task-flag and passcode answers
                     # (r10, r11 at 8199D104), the logon parameter result (r3 at 8199D14C)
                     # and the skip path (8199D1D4).
                     0x8199CF80:("XamUserLogonTaskProc","user",("r11","r19")),
                     0x8199D0D8:("XamUserLogonTaskProc","user_flags",("r10","r9")),
                     0x8199D104:("XamUserLogonTaskProc","user_gate",("r10","r11")),
                     0x8199D14C:("XamUserLogonTaskProc","user_param",("r3",)),
                     0x8199D1D4:("XamUserLogonTaskProc","user_skip",("r9",)),
                     # Inside 8199C310: the request built for each user (8199BB18, r3 at
                     # 8199C528), its check (8199C1A0, r3 at 8199C558) with the two answers
                     # that decide it (8199BFD8 r3 at 8199C248, 8199C170 r3 at 8199C2A0),
                     # and the error kept on the user (r31, r30 at 8199C5D0).
                     0x8199C528:("XamUserLogonPrelogon","request",("r3","r30")),
                     0x8199C558:("XamUserLogonPrelogon","check",("r3","r30")),
                     0x8199C248:("XamUserLogonPrelogon","lookup",("r3",)),
                     0x8199C2A0:("XamUserLogonPrelogon","state",("r3",)),
                     0x8199C5D0:("XamUserLogonPrelogon","user_error",("r31","r30")),
                     # XAM's coroutine scheduler (run 49156647997 faulted in RunCycleInFiber
                     # with a null scheduler): the handle CoSchedulerCreate returns as it is
                     # stored (r3 at 816E6F7C), and the handle CoSchedulerRunCycle (817F42F8)
                     # and RunCycleFiberProc (r6 at 817F42A0) receive.
                     0x816E6F7C:("CoSchedulerCreate","stored",("r3",)),
                     0x817F42F8:("CoSchedulerRunCycle","entry",("r3",)),
                     0x817F42A0:("CoroutineScheduler::RunCycleFiberProc","entry",("r3","r6"))},
}

def points():
    xam={a:(name,"entry") for name,a in EXPORTS.items()}
    xam[SIGNIN_RETURN]=("XamUserGetSigninState","return")
    xam.update(ENUMERATION_RESULTS)
    for a,name in STORAGE_CALLS.items():
        if a in xam or a+4 in xam:raise ValueError("duplicate original trace")
        xam[a]=(name,"call")
        if name in STATUS:xam[a+4]=(name,"return")
    result={"generated_xam":xam,"generated_hud":{0x913F8D00:("hud","entry")},
            **{"generated_"+name:{s[4]:(name,"entry")} for name,s in SPECS.items()}}
    for module,extra in FILTER_TRACE.items():
        if set(extra)&set(result[module]):raise ValueError("duplicate filter trace")
        result[module].update(extra)
    # The Live Hive lookup both XamQueryLiveHiveA and W reach (8169AA48, the key in r3): which
    # keys the signed-in dashboard asks GetLiveConfig's hive for.
    xam[0x8169AA48]=("LiveHiveLookup","entry")
    # XDemUpd::ReportLoadFailure (817F4ED0): an online extension (luaext.xex, Dash.*.lex) that
    # the demand-update fetcher could not load; its name (r3) and status (r4).
    xam[0x817F4ED0]=("DemUpdLoadFailure","entry")
    xam[0x817F4ED4]=("DemUpdLoadFailure","status",("r4","r5"))
    # The dashboard's Epix manifest reader (dash 9232F518): its status as it returns (r30 at
    # 9232F748; 8B01000D is a digest mismatch, 8B010007 a manifest with no channels) and the
    # homepage manager's offline fallback (9232BA40, its result r26 at 9232BBD4).
    result["generated"]={0x9232F518:("EpixReadManifest","entry",("r3","r4","lr")),
                         0x9232F748:("EpixReadManifest","status",("r30","r28")),
                         0x9232BBD4:("EpixHomepageFallback","result",("r26","r27")),
                         # Epix slot conditions (9232ADF8 switches on the condition id): the
                         # EcoIsFamily case (global 92A48524, set only by a "familymode=yes"
                         # option), the EcoVideoMarketplaceAvailable case (XAM 0x59E bit 3) and
                         # the shared store of r11 into the condition's result (+0x18 of r31).
                         0x9232AF78:("EpixCondIsFamily","entry",("r31",)),
                         0x9232AEB4:("EpixCondVideoMarket","entry",("r31",)),
                         0x9232AE6C:("EpixCondResult","result",("r11","r31")),
                         # The marketplace-backed conditions (offer available, game played,
                         # trial and subscription ending) and the switch's return (r30, a
                         # failure there drops the condition's slot).
                         0x9232AE74:("EpixCondOffer","entry",("r31",)),
                         0x9232AE80:("EpixCondGamePlayed","entry",("r31",)),
                         0x9232AEFC:("EpixCondTrialEnding","entry",("r31",)),
                         0x9232AF10:("EpixCondSubscriptionEnding","entry",("r31",)),
                         0x9232AFA4:("EpixCondReturn","result",("r30","r31")),
                         # The Epix <config> option parser (9232CD08), the only writer of the
                         # IsFamily global: past its kernel-flag gate (9232CD7C, the element text
                         # in r30) and at its familymode option (9232CEE0, the value in r30).
                         0x9232CD7C:("EpixConfigOption","entry"),
                         0x9232CEE0:("EpixConfigFamilyMode","entry")}
    result["generated_sep_guide_tfa"]={0x901231E8:("luaG_runerror","entry"),
                                       0x9011E1C0:("luaL_error","entry"),
                                       0x90120240:("luaD_throw","entry")}
    return result

def verify_export_join(original):
    if original!=EXPORTS:raise ValueError("original offline profile export join differs")

def verify_storage_join(report):
    actual={(int(x["site"],16),name) for name,items in report["boundary_sites"].items()
            for x in items if x["linked"]}
    if not set(STORAGE_CALLS.items())<=actual:raise ValueError("original storage trace plan differs")

# Sites that report guest strings: address -> ("failed" or "always", registers holding strings).
# 816EDDD4: ScanPackagesOnDevice after checking one manifest item (r3 status, r27 name).
# 816EF870: XamContentOpenPackageFile entry (r3 and r4, the paths it is given).
PATH_TRACES={"generated_xam":{0x8169AA48:("always",("r3",)),0x817F4ED0:("always",("r3",)),0x816E9950:("always",("r4",)),0x816EDDD4:("failed",("r27",)),
                               0x8168BFE0:("always",("r3","r30")),0x816EF870:("always",("r3","r4"))},
             # Guide.TFA's Lua runtime: luaG_runerror (901231E8, the format in r4 and the operand
             # and type names in r5-r8) and luaL_error (9011E1C0, the format in r4 and its first
             # argument in r5), so an unhandled script error is logged before Lua's panic exits.
             "generated_sep_guide_tfa":{0x901231E8:("always",("r4","r5","r6","r7","r8")),
                                        0x9011E1C0:("always",("r4","r5")),
                                        # luaD_throw: the error code (r4), the caller and the error
                                        # object on top of the Lua stack.
                                        0x90120240:("lua_throw",())},
             "generated":{0x9232CD7C:("always",("r30",)),0x9232CEE0:("always",("r30",))}}


# Modules that exist only where the system extended partition is part of the build.
OPTIONAL_MODULES={"generated_sep_guide_tfa"}


def insert(source,module,plan):
    if STAMP in source:raise ValueError("duplicate profile trace")
    out=[];hits=collections.Counter()
    for line in source.splitlines(keepends=True):
        out.append(line)
        m=MARKER.fullmatch(line.rstrip("\r\n"))
        if not m:continue
        a=int(m[2],16)
        if a not in plan:continue
        name,phase,*regs=plan[a];hits[a]+=1
        p=m[1]
        exact_status=module=="generated_xam" and (a in ENUMERATION_RESULTS or a in STFS_RESULTS)
        # For return markers only classify the already-produced r3 status.
        # This does not access guest addresses, buffers or argument values.
        result='(ctx.r3.u32==0?"zero":(ctx.r3.u32&0x80000000u?"negative":"positive"))' if phase=="return" else '"observed"'
        if module=="generated_xam" and a==SIGNIN_RETURN:
            result='(ctx.r29.u32==0?"signed_out":(ctx.r29.u32==1?"local":(ctx.r29.u32==2?"online":"unknown")))'
        fmt,arg=("0x%08X","static_cast<unsigned>(ctx.r3.u32)") if exact_status else ("%s",result)
        if regs:
            # Register identity trace: code addresses and object handles only.
            fmt=" ".join(f"{r}=0x%08X" for r in regs[0])
            arg=",".join(f"static_cast<unsigned>(ctx.{r}.u32)" if r!="lr" else "static_cast<unsigned>(ctx.lr)"
                         for r in regs[0])
        # These sites are shared by all XAM enumerators. Match the original
        # profile application and allocation message so unrelated calls
        # cannot exhaust sampling before a profile is requested.
        guard='std::getenv("X360_METRO_PROFILE_TRACE")'
        if module=="generated_xam" and a in PROFILE_OBJECT_RESULTS:
            guard+=' && ctx.r29.u32==0xFEu && ctx.r28.u32==0x23001u'
        if a in PATH_TRACES.get(module,{}):
            # The status (r3) and the guest strings the named registers point to, read through
            # the guest memory (at most 160 characters each); "failed" sites report only a
            # negative r3.
            condition,string_regs=PATH_TRACES[module][a]
            test=f'{guard} && (ctx.r3.u32&0x80000000u)' if condition=="failed" else guard
            out.append(p+f'if ({test}) {{\n')
            out.append(p+'  auto metro_string=[&](unsigned address) {\n')
            out.append(p+'    std::string text;\n')
            out.append(p+'    if (auto* metro_thread=rex::kernel::KernelThread::GetCallingThread()) {\n')
            out.append(p+'      auto span=metro_thread->GetRuntime().GetGuestMemory().GetReadOnlySpan(address,160);\n')
            out.append(p+'      if (span) for (auto metro_char:*span) { if (metro_char==std::byte{0}) break; text.push_back(static_cast<char>(metro_char)); }\n')
            out.append(p+'    }\n')
            out.append(p+'    return text;\n')
            out.append(p+'  };\n')
            if condition=="lua_throw":
                # Lua 5.1 layout: L->top at +8; a TValue is 16 bytes with its type at +8; a
                # string's characters follow its 16-byte header.
                out.append(p+'  auto metro_u32=[&](unsigned address) -> unsigned {\n')
                out.append(p+'    auto* metro_thread=rex::kernel::KernelThread::GetCallingThread();\n')
                out.append(p+'    if (!metro_thread) return 0;\n')
                out.append(p+'    auto span=metro_thread->GetRuntime().GetGuestMemory().GetReadOnlySpan(address,4);\n')
                out.append(p+'    if (!span) return 0;\n')
                out.append(p+'    unsigned value=0; for (auto metro_byte:*span) value=(value<<8)|static_cast<unsigned>(metro_byte);\n')
                out.append(p+'    return value;\n')
                out.append(p+'  };\n')
                out.append(p+'  const unsigned metro_top=metro_u32(ctx.r3.u32+8);\n')
                out.append(p+'  const unsigned metro_type=metro_u32(metro_top-8);\n')
                out.append(p+'  const unsigned metro_value=metro_u32(metro_top-16);\n')
                out.append(p+f'  std::fprintf(stderr,"METRO_PROFILE_TRACE module={module} pc={a:08X} api={name} phase={phase} errcode=%u lr=0x%08X top=0x%08X words=%08X,%08X,%08X,%08X type=%u message=%s\\n",static_cast<unsigned>(ctx.r4.u32),static_cast<unsigned>(ctx.lr),metro_top,metro_u32(metro_top-16),metro_u32(metro_top-12),metro_u32(metro_top-8),metro_u32(metro_top-4),metro_type,metro_type==4?metro_string(metro_value+16).c_str():"");\n')
                out.append(p+'}\n')
                continue
            fmt=" ".join(f"{r}=%s" for r in string_regs)
            args="".join(f",metro_string(ctx.{r}.u32).c_str()" for r in string_regs)
            out.append(p+f'  std::fprintf(stderr,"METRO_PROFILE_TRACE module={module} pc={a:08X} api={name} phase={phase} result=r3=0x%08X {fmt}\\n",static_cast<unsigned>(ctx.r3.u32){args});\n')
            out.append(p+'}\n')
            continue
        out.extend([
            p+f'if ({guard}) {{\n',
            p+'  static std::atomic<unsigned> metro_profile_samples{0};\n',
            p+'  const auto metro_profile_n=metro_profile_samples.fetch_add(1,std::memory_order_relaxed)+1;\n',
            p+('  if (true)\n' if name in UNSAMPLED else
               '  if (metro_profile_n<=8 || (metro_profile_n&(metro_profile_n-1))==0)\n'),
            p+f'    std::fprintf(stderr,"METRO_PROFILE_TRACE module={module} pc={a:08X} api={name} phase={phase} count=%u result={fmt}\\n",metro_profile_n,{arg});\n',
            p+'}\n'])
    includes="\n#include <atomic>\n#include <cstdio>\n#include <cstdlib>\n"
    if any(a in PATH_TRACES.get(module,{}) for a in hits):
        includes+="#include <cstddef>\n#include <string>\n#include <rex/kernel/guest_memory.h>\n#include <rex/kernel/object/kernel_thread.h>\n#include <rex/kernel/title_runtime.h>\n"
    return (STAMP+includes+"".join(out),hits) if hits else (source,hits)


SERVICE_HELPER = '\n#include <charconv>\n#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n#include <rex/kernel/guest_memory.h>\n#include <rex/kernel/object/kernel_thread.h>\n#include <rex/kernel/title_runtime.h>\n\nnamespace {\nvoid metro_report_local_service_profile(rex::u32 user, rex::u32 flags, rex::u32 output,\n                                        rex::u32 status) {\n    const char* configured=std::getenv("X360_METRO_SERVICE_GUEST_XUID");\n    // Only observe the unfiltered original port-zero sign-in request.\n    if (!configured || user!=0 || flags!=0 || std::strlen(configured)!=16) return;\n    rex::u64 expected=0;\n    const auto conversion=std::from_chars(configured,configured+16,expected,16);\n    if (conversion.ec!=std::errc{} || conversion.ptr!=configured+16 || !expected) return;\n\n    bool matched=false;\n    auto* thread=rex::kernel::KernelThread::GetCallingThread();\n    if (status==0 && thread && output && output<=0xfffffff0u) {\n        auto& memory=thread->GetRuntime().GetGuestMemory();\n        // Verified 17559 XamUserGetSigninInfo writes XUID at +0 and state at +12.\n        const auto xuid=memory.Load<rex::be_u64>(output);\n        const auto state=memory.Load<rex::be_u32>(output+12);\n        matched=xuid && state && static_cast<rex::u64>(*xuid)==expected &&\n                static_cast<rex::u32>(*state)==1;\n    }\n    std::fprintf(stderr,"METRO_LOCAL_SERVICE_PRESENCE=%s\\n",matched?"local":"offline");\n}\n} // namespace\n'

def insert_service_observer(source):
    if "DEFINE_REX_FUNC(sub_816DDB20)" not in source:
        return source
    if "METRO_LOCAL_SERVICE_PRESENCE=" in source:
        raise ValueError("duplicate local presence observer")
    entry = "// METRO_GUEST_PC 816DDB20\n"
    finish = "// METRO_GUEST_PC 816DDD20\n"
    if source.count(entry)!=1 or source.count(finish)!=1:
        raise ValueError("original sign-in info observer markers differ")
    source=source.replace(entry,entry+
        "\tconst auto metro_service_user=ctx.r3.u32;\n"
        "\tconst auto metro_service_flags=ctx.r4.u32;\n"
        "\tconst auto metro_service_output=ctx.r5.u32;\n",1)
    source=source.replace(finish,finish+
        "\tmetro_report_local_service_profile(metro_service_user,metro_service_flags,\n"
        "\t                                   metro_service_output,ctx.r27.u32);\n",1)
    return SERVICE_HELPER+"\n"+source


# Traces reported on every call: the Epix reader returns once per manifest poll (about a minute).
UNSAMPLED={"EpixReadManifest","EpixCondIsFamily","EpixCondVideoMarket","EpixCondResult",
           "EpixCondOffer","EpixCondGamePlayed","EpixCondTrialEnding","EpixCondSubscriptionEnding",
           "EpixCondReturn"}

UNSIGNED_EPIX_SOURCE=ROOT/"enhanced"/"metro_unsigned_epix.hpp"
# The guest block each opt-in hook runs before, and the function it calls there.
UNSIGNED_EPIX_HOOKS={"// METRO_GUEST_PC 9231E864":"metro_allow_unsigned_epix",
                     "// METRO_GUEST_PC 9231CCBC":"metro_digest_unsigned_epix"}


def insert_unsigned_epix(source):
    """The opt-in enhanced Epix home override (records/patches.tsv metro_unsigned_epix_home):
    before dash 9231E864 passes the download flags (r30) to the Epix reader, and where
    9231CC70 accepts an unsigned download (9231CCBC), which records its content digest."""
    if not any(l.strip() in UNSIGNED_EPIX_HOOKS for l in source.splitlines()):
        return source
    if "metro_allow_unsigned_epix" in source:
        raise ValueError("duplicate unsigned Epix override")
    out=[]
    for line in source.splitlines(keepends=True):
        out.append(line)
        if (hook:=UNSIGNED_EPIX_HOOKS.get(line.strip())):
            p=line[:len(line)-len(line.lstrip())]
            out.append(p+'if (const char* metro_mode=std::getenv("X360_METRO_UNSIGNED_EPIX"); '
                       'metro_mode && metro_mode[0]==\'1\' && !metro_mode[1]) '
                       f'{hook}(ctx);\n')
    return ("\n#include <array>\n#include <atomic>\n#include <cstdint>\n#include <cstdio>\n"
            "#include <cstdlib>\n#include <cstring>\n#include <span>\n"
            "#include <rex/kernel/guest_memory.h>\n#include <rex/kernel/title_runtime.h>\n"+
            UNSIGNED_EPIX_SOURCE.read_text()+"\n"+"".join(out))


def instrument(folder):
    report={};pending={}
    for module,plan in points().items():
        total=collections.Counter()
        directory=folder/module
        if module in OPTIONAL_MODULES and not directory.is_dir():continue
        if not directory.is_dir():raise ValueError("missing native profile directory "+module)
        for path in sorted(directory.rglob("*.cpp")):
            if path.is_symlink():raise ValueError("generated symlink")
            original=path.read_text()
            source,hits=insert(original,module,plan)
            if module=="generated_xam":
                source=insert_service_observer(source)
            if module=="generated":
                source=insert_unsigned_epix(source)
            if source!=original:
                pending[path]=source
            total.update(hits)
        report[module]={"expected":len(plan),"covered":len(total),
                        "points":[{"pc":f"{a:08X}","api":n,"phase":p,"occurrences":total[a]}
                                  for a,(n,p,*_) in sorted(plan.items())]}
        if not total:raise ValueError("no actual profile trace markers "+module)
        if module=="generated_xam" and (missing:=set(ENUMERATION_RESULTS).difference(total)):
            raise ValueError("missing original profile enumeration trace markers "+
                             ", ".join(f"{pc:08X}" for pc in sorted(missing)))
    for path,source in pending.items():path.write_text(source)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--receipt",type=Path,required=True)
    a=p.parse_args()
    if not all(x.resolve().is_relative_to(ROOT/"build") for x in (a.folder,a.receipt)):p.error("generated paths only")
    report=instrument(a.folder)
    a.receipt.parent.mkdir(parents=True,exist_ok=True)
    a.receipt.write_text(json.dumps(report,indent=2)+"\n")
    print("Original offline profile trace coverage",{k:(v["covered"],v["expected"]) for k,v in report.items()})
if __name__=="__main__":main()
