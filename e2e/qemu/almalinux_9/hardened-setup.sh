#!/bin/bash
# rAudit "hardened" e2e profile for AlmaLinux (RHEL rebuild), shared by every
# supported major release (8, 9 and 10). The release differences are handled
# in place, keyed on the major version of /etc/os-release.
#
# It derives from the Debian profile (same sysctl, module, audit, sshd and
# sudo hardening) with the RHEL equivalents: dnf, SELinux instead of AppArmor,
# authselect PAM stacks configured through faillock.conf/pwhistory.conf/
# pwquality.conf, grubby for the BLS kernel command line, cronie, `nobody` group.
#
# Only persistent configuration is applied, the VM is not rebooted, so the
# kernel command line and the hardened fstab only exist on disk.
set -euo pipefail

# default account of the AlmaLinux cloud images, used by the harness over SSH
ADMIN_USER=almalinux

# shellcheck source=/dev/null
. /etc/os-release
EL_MAJOR=${VERSION_ID%%.*}

dnf install -y --setopt=install_weak_deps=False \
    openssh-server \
    sudo \
    audit \
    chrony \
    acl \
    kmod \
    libpwquality \
    authselect \
    cronie \
    nginx \
    procps-ng \
    grubby \
    grub2-tools \
    policycoreutils
# packages of the chrony, logging, DNS, ProFTPD and USBGuard block at the
# end of the script, installed before the package manager is reconfigured
if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        rsyslog systemd-coredump systemd-resolved usbguard \
        proftpd-core proftpd-mod-crypto openssl
else
    # systemd-coredump is in systemd-udev, systemd-resolved is in systemd on
    # EL8 and a package of its own from EL9; ProFTPD comes from EPEL, its
    # libmemcached dependency from CRB (PowerTools on EL8)
    dnf install -y --setopt=install_weak_deps=False rsyslog systemd-udev usbguard openssl
    dnf install -y --setopt=install_weak_deps=False systemd-resolved || true
    dnf install -y epel-release dnf-plugins-core
    dnf config-manager --set-enabled crb 2>/dev/null ||
        dnf config-manager --set-enabled powertools || true
    dnf install -y --setopt=install_weak_deps=False proftpd || true
fi
# EL10 (like Fedora) moved augenrules and /etc/audit/rules.d/ to audit-rules
if dnf list --available audit-rules >/dev/null 2>&1 || rpm -q audit-rules >/dev/null 2>&1; then
    dnf install -y --setopt=install_weak_deps=False audit-rules
fi
# iptables is the nft flavour on EL9+, a separate package name there
dnf install -y --setopt=install_weak_deps=False iptables-nft ||
    dnf install -y --setopt=install_weak_deps=False iptables

# every module the KM* checks cover (crates/rules/src/modprobe.rs), the
# ones already loaded are unloaded at the end of the setup
MODULES_BLACKLIST="
    amd76x_edac ath_pci cdrom evbug snd_aw2 snd_intel8x0 snd_intel8x0m snd_pcsp
    sr_mod usbkbd usbmouse
"

MODULES_DISABLED="
    104_quad_8 6lowpan 6pack 9p 9pnet 9pnet_fd 9pnet_rdma 9pnet_usbg
    9pnet_virtio 9pnet_xen ac97 ac97_codec ac97_plugin_ad1980 ac97_plugin_wm97xx
    acquirewdt acrn ad1816 ad1848 ad1889 adfs adlib_card adummy adutux
    advantech_ec_wdt advantechwdt aedsp16 af_802154 af_alg af_key affs alcor_pci
    algif_aead algif_hash algif_rng algif_skcipher ali5455 alim1535_wdt
    alim7101_wdt altera_cvp altera_freeze_bridge altera_pr_ip_core altera_ps_spi
    altera_stapl amd_axi_w1 aoe apds9802als apds990x apple_mfi_fastcharge
    appledisplay appletalk applicom aqc111 arc_rawmode arc_rimi arcfb arcnet
    ark3116 arkfb arp_tables arptable_filter asix asus_acpi at24 at25 ath3k
    ath_pci ati_remote atm atmtcp aty128fb atyfb audio auth_rpcgss avmfritz
    awe_wave ax25 ax88179_178a batman_adv baycom_par baycom_ser_fdx
    baycom_ser_hdx bcm203x bcm43xx bcm_vk bcma_hcd befs belkin_sa bfs bfusb
    bh1770glc bluecard_cs bluetooth bluetooth_6lowpan bnep bpa10x bpqether
    br2684 brd bt3c_cs btaudio btbcm btintel btintel_pcie btmrvl btmrvl_sdio
    btmtk btmtksdio btmtkuart btnxpuart btqca btrsi btrtl btsdio btusb c_can
    c_can_pci c_can_platform cadence_wdt caif caif_socket caif_usb can can327
    can_bcm can_dev can_gw can_isotp can_j1939 can_raw capmode carminefb catc
    cb710 cc770 cc770_isa cc770_platform cdc_eem cdc_ether cdc_mbim cdc_ncm
    cdc_wdm ceph cfag12864b cfag12864bfb cfg80211 cgbc_wdt ch341 ch9200 chaoskey
    charlcd chnl_net cifs cifs_arc4 cifs_md4 cirrusfb clip cmpci coda com20020
    com20020_cs com20020_pci com90io com90xx comedi comedi_8254 comedi_8255
    comedi_bond comedi_example_test comedi_isadma comedi_parport comedi_pci
    comedi_pcmcia comedi_test comedi_usb counter cp210x cpu5wdt cpuid cramfs
    cros_ec_wdt crypto_user cs4232 cs4281 cs461x cs46xx ctucanfd ctucanfd_pci
    cx2341x cx82310_eth cxacru cxgbit cyber2000fb cyblafb cypress_cy7c63
    cypress_firmware cypress_m8 cytherm da9052_wdt da9055_wdt da9062_wdt
    da9063_wdt dca dccp de4x5 decnet defxx dfl dfl_afu dfl_fme dfl_fme_br
    dfl_fme_mgr dfl_fme_region dfl_n3000_nios dfl_pci digi_acceleport dlm dm9601
    dmasound_core dmasound_pmac drbd ds1682 ds2482 ds2490 dsa_core dsbr100
    dtl1_cs dummy_can dummy_irq dummy_stm dv1394 dvb_core dvb_dummy_fe dvb_pll
    dw_wdt dw_xdata_pcie dwc3_haps ebc_c384_wdt econet ee1004 eepro100
    efi_secret efs ehci_fsl ehset emi26 emi62 ems_pci ems_pcmcia ems_usb emu10k1
    emu10k1_gp enclosure ene_ir eni erofs es1370 es1371 esd_402_pci esd_usb
    esssolo1 etas_es58x eth1394 eurotechwdt exar_wdt exfat exofs ezusb f2fs
    f71808e_wdt f81232 f81534 f81601 f81604 farsync fb_ddc fdp fdp_i2c
    fintek_cir firedtv firewire_core firewire_net firewire_ohci firewire_sbp2
    floppy fm801_gp fore_200e forte fou fou6 fpga_bridge fpga_mgr fpga_region
    freevxfs fsl_mph_dr_of ftdi_sio fwctl g450_pll g_acm_ms g_audio g_cdc g_dbgp
    g_ether g_ffs g_hid g_mass_storage g_midi g_ncm g_nokia g_printer g_serial
    g_webcam g_zero gadgetfs gameport garmin_gps gb_beagleplay gb_es2
    genwqe_card gfs2 gl620a gnss gnss_mtk gnss_serial gnss_sirf gnss_ubx
    gnss_usb grace greybus gru gs_usb gus gx1fb hamradio hangcheck_timer harmony
    hci hci_bcm4377 hci_nokia hci_uart hci_vhci hd44780 hd44780_common hdlc
    hdlc_cisco hdlc_fr hdlc_ppp hdlc_raw hdlc_raw_eth hdlc_x25 hdlcdrv he
    hecubafb hfcmulti hfcpci hfcsusb hfs hfsplus hgafb hi311x hidp hmc6352 hpfs
    hpilo hpwdt hso hsr ht16k33 huawei_cdc_ncm hv_balloon hv_netvsc hv_sock
    hv_storvsc hv_utils hv_vmbus i2c_matroxfb i6300esb i740fb i810_audio i810fb
    i82092 i8254 iTCO_vendor_support iTCO_wdt ib700wdt ibmasm ibmasr ics932s401
    idmouse idt77252 idt_89hpesx idt_gen2 idt_gen3 idtcps ie6xx_wdt ieee802154
    ieee802154_6lowpan ieee802154_socket ife ifi_canfd igorplugusb iguanair ila
    img_ascii_lcd imon industrialio int51x1 intel_agp intel_oc_wdt intel_qep
    intel_th intel_th_acpi intel_th_gth intel_th_msu intel_th_msu_sink
    intel_th_pci intel_th_pti intel_th_sth intel_wmi_thunderbolt intelfb
    interrupt_cnt io_edgeport io_ti iowarrior ip_tables ipack ipaq iphase ipheth
    ipoctal ipx ir_toy irda iscsi_target_mod iscsi_tcp isdnhdlc isight_firmware
    isl29003 isl29020 isp116x_hcd isp1760 it8712f_wdt it87_wdt ite_cir
    janz_ican3 jffs2 jfs jmb38x_ms joydev kafs kahlua kalmia kaweth kcm
    kcomedilib kempld_wdt keyspan kl5kusb105 ks0108 ks8995 ksmbd kvaser_pci
    kvaser_pciefd kvaser_usb kvm kvm_amd kvm_intel kyrofb l1oip l2tp_core
    l2tp_debugfs l2tp_eth l2tp_ip l2tp_ip6 l2tp_netlink l2tp_ppp lan78xx lan9252
    lanai lapb lapbether lattice_ecp3_config lattice_sysconfig
    lattice_sysconfig_spi lcd2s ldusb lec legousbtower lenovo_se10_wdt
    lenovo_se30_wdt lg_vl6000 libceph libcomposite libiscsi line_display
    lis3lv02d lockd lp lvstest lxfb m24lr m2m_deinterlace mISDN_core mISDN_dsp
    mISDNinfineon mISDNipac mISDNisar m_can m_can_pci m_can_platform mac80211
    mac80211_hwsim mac802154 machxo2_spi machzwd macmodes mad16 maestro maestro3
    matrox_w1 matroxfb_DAC1064 matroxfb_Ti3026 matroxfb_accel matroxfb_base
    matroxfb_bases matroxfb_crtc2 matroxfb_g450 matroxfb_maven matroxfb_misc
    maui max63xx_wdt max6875 max6959 mb862xxfb mc mcb mcb_lpc mcb_pci mcba_usb
    mceusb mchp_pci1xxxx_gp mchp_pci1xxxx_gpio mchp_pci1xxxx_otpe2p mcp251x
    mcp251xfd mcs7830 mct_u232 mctp mdc800 mei_phy mei_wdt memstick mena21_wdt
    menf21bmc_wdt menz69_wdt metro_usb metronomefb microchip_spi microcode
    microread microread_i2c microread_mei minix mkiss mlx5_fwctl mlx_wdt mos7720
    mos7840 most_cdev most_core most_snd most_usb mousedev mpls_gso
    mpls_iptunnel mpls_router mpoa mpu401 ms_block mshv_root mspro_block mtd
    mxuport n411 n_gsm n_hdlc navman nbd nci nci_spi nci_uart nct6694_canfd
    nct6694_wdt neofb net1080 netjet netrom nfc nfc_digital nfcmrvl nfcmrvl_i2c
    nfcmrvl_spi nfcmrvl_uart nfcmrvl_usb nfcsim nfs nfs_acl nfs_common
    nfs_layout_flexfiles nfs_layout_nfsv41_files nfsd nfsv2 nfsv3 nfsv4 nhc_dest
    nhc_fragment nhc_hop nhc_ipv6 nhc_mobility nhc_routing nhc_udp ni903x_wdt
    ni_routes_test nic7018_wdt nicstar nilfs2 nitro_enclaves nm256_audio nosy
    nsh nsm ntb ntb_msi_test ntb_netdev ntb_perf ntb_pingpong ntb_tool
    ntb_transport ntfs ntfs3 ntsync null_blk nuvoton_cir nv_tco nvidiafb nxp_nci
    nxp_nci_i2c ocfb ocfs2 ocfs2_dlm ocfs2_dlmfs ocfs2_nodemanager
    ocfs2_stack_o2cb ocfs2_stack_user ocfs2_stackglue of_xilinx_wdt ohci1394
    omfs omninet openvswitch opl3 opl3sa opl3sa2 opticon option orangefs oti6858
    oxu210hp_hcd p8022 p8023 panel parport parport_cs parport_pc parport_serial
    pas2 pc300too pc87413_wdt pci200syn pcmcia pcmcia_core pcmcia_rsrc pcspkr
    pcwd_pci pcwd_usb pd6729 pds_fwctl peak_pci peak_pciefd peak_usb peci
    peci_cpu pegasus phantom phonet phy_can_transceiver pkcs7_test_key pktgen
    pl2303 plip plusb plx_pci pm2fb pm3fb pmt_class pmt_crashlog pmt_discovery
    pmt_telemetry pn532_uart pn533 pn533_i2c pn533_usb pn544 pn544_i2c pn544_mei
    pn_pep port100 ppdev pppoatm pretimeout_panic prism54 psample psmouse psnap
    pss pstore_blk pstore_zone pvcalls_front pvpanic pvpanic_mmio qmi_wwan qnx4
    qnx6 qrtr qrtr_mhi qrtr_smd qrtr_tun quatech2 r592 r8152 r8153_ecm
    r8a66597_hcd radeonfb radio_shark rave_sp_wdt raw1394 raw_gadget rbd rc_core
    rc_loopback rds rds_rdma rds_tcp redrat3 reiserfs retu_wdt rfc1051 rfc1201
    rfcomm rio_cm rio_mport_cdev rio_scan rivafb rme96xx rnbd_client rnbd_server
    rndis_host romfs rose rpcrdma rpcsec_gss_krb5 rtl8150 rtsx_pci rtsx_usb
    rtsx_usb_ms rxrpc s1d13xxxfb s3fb s3fwrn5 s3fwrn5_i2c s3fwrn82_uart
    safe_serial savagefb sb sb_lib sbc60xxwdt sbc_epx_c3 sbc_fitpc2_wdt sbp2
    sbp_target sc1200wdt sch311x_wdt scsi_transport_iscsi sctp sctp_diag
    seg_led_gpio sequencer serial_ir sev_guest sgalaxy sgi_w1 shark2 sierra
    sierra_net simatic_ipc_wdt siox_bus_gpio siox_core sis_agp sisfb sisusbvga
    sja1000 sja1000_isa sja1000_platform skfp sl811_cs sl811_hcd slcan slimbus
    sm501fb sm712fb smc smc_diag smpro_errmon smpro_misc smsc37b787_wdt smsc75xx
    smsc95xx smscufx snd snd_aloop snd_dummy snd_hda_core snd_mixer_oss
    snd_mpu401 snd_mpu401_uart snd_mts64 snd_opl3_lib snd_opl3_synth snd_pcm
    snd_pcm_oss snd_pcmtest snd_portman2x4 snd_seq snd_seq_device
    snd_serial_u16550 snd_timer snd_virmidi snd_vx_lib snd_xen_front softdog
    softing softing_cs solos_pci sonicvibes sound soundcard soundcore sp5100_tco
    spcp8x5 speedfax speedtch squashfs sr9700 sr9800 ssb_hcd sscape ssd1307fb
    sstfb ssu100 st21nfca_hci st21nfca_i2c st95hf st_nci st_nci_i2c st_nci_spi
    stm_console stm_core stm_ftrace stm_heartbeat stm_p_basic stm_p_sys_t
    streamzap suni sunrpc svgalib symbolserial sysv target_core_file
    target_core_iblock target_core_mod target_core_pscsi target_core_user
    tcan4x5x tcm_fc tcm_loop tcm_usb_gadget tcrypt tdfxfb tdx_guest tea575x
    thunderbolt thunderbolt_net ti_usb_3410_5052 tifm_7xx1 tifm_core tifm_ms
    tipc tipc_diag tls tpci200 tps6594_esm tps6594_pfsm tqmx86_wdt
    trancevibrator trf7970a trident tridentfb trix tsi721_mport tsl2550
    tsm_report ttpci_eeprom ttusbir tuner tveeprom twl4030_wdt typec_thunderbolt
    uart401 uart6850 uas ubifs ublk_drv ucan udc_core udf udlfb ueagle_atm ufs
    uio uio_aec uio_cif uio_dfl uio_dmem_genirq uio_hv_generic uio_mf624
    uio_netx uio_pci_generic uio_pci_generic_sva uio_pdrv_genirq uio_sercos3
    ums_alauda ums_cypress ums_datafab ums_eneub6250 ums_freecom ums_isd200
    ums_jumpshot ums_karma ums_onetouch ums_realtek ums_sddr09 ums_sddr55
    usb_8dev usb_debug usb_f_acm usb_f_ecm usb_f_ecm_subset usb_f_eem usb_f_ffs
    usb_f_fs usb_f_hid usb_f_mass_storage usb_f_midi usb_f_midi2 usb_f_ncm
    usb_f_obex usb_f_phonet usb_f_printer usb_f_rndis usb_f_serial usb_f_ss_lb
    usb_f_tcm usb_f_uac1 usb_f_uac1_legacy usb_f_uac2 usb_f_uvc usb_midi
    usb_storage usb_wwan usbatm usbio usbip_core usbip_host usbip_vudc usblcd
    usblp usbmon usbnet usbserial usbsevseg usbtest usbtmc uss720 uv_mmtimer
    uvcvideo uvesafb v4l2_async v4l2_cci v4l2_common v4l2_dv_timings
    v4l2_flash_led_class v4l2_fwnode v4l2_mem2mem v_midi vboxguest vboxsf
    vboxvideo vcan vesafb vfb vfio vfio_iommu_type1 vfio_pci vga16fb vhci_hcd
    vhost vhost_net vhost_scsi vhost_vsock via82cxxx_audio via_wdt viafb vicodec
    video1394 videodev vim2m vimc virtio_balloon virtio_bt virtio_console
    virtiofs virtual_ncidev visl visor vivid vmgenid vmk80xx vmw_balloon
    vmw_vmci vmw_vsock_virtio_transport vmw_vsock_virtio_transport_common
    vmw_vsock_vmci_transport vmwgfx vport_geneve vport_gre vport_vxlan vsock
    vt8623fb vxcan w1_ds2405 w1_ds2406 w1_ds2408 w1_ds2413 w1_ds2423 w1_ds2430
    w1_ds2431 w1_ds2433 w1_ds2438 w1_ds250x w1_ds2780 w1_ds2781 w1_ds2805
    w1_ds28e04 w1_ds28e17 w1_gpio w1_smem w1_therm w1_uart w6692 w83627hf_wdt
    w83877f_wdt w83977f_wdt wafer5823wdt wanxl wavefront wdat_wdt wdt_pci
    whiteheat winbond_cir wire wm831x_wdt wm8350_wdt x25 xbox_remote xen_blkback
    xen_evtchn xen_fbfront xen_front_pgdir_shbuf xen_gntalloc xen_gntdev xen_hcd
    xen_netback xen_pciback xen_privcmd xen_scsiback xen_tpmfront xen_wdt xenfs
    xilinx_core xilinx_pr_decoupler xilinx_selectmap xilinx_spi xillybus_class
    xillybus_core xillybus_pcie xillyusb xp xpad xpc xpnet xr_serial xusbatm yam
    yenta_socket ymfpci yurex zaurus ziirave_wdt zloop zonefs
"

{
    for m in ${MODULES_BLACKLIST}; do
        echo "blacklist ${m}"
    done
} >/etc/modprobe.d/99-hardened-blacklist.conf

{
    for m in ${MODULES_DISABLED}; do
        echo "install ${m} /bin/true"
    done
} >/etc/modprobe.d/99-hardened-disabled.conf

chmod 0644 /etc/modprobe.d/99-hardened-blacklist.conf /etc/modprobe.d/99-hardened-disabled.conf

cat >/etc/sysctl.d/zz-hardened-kernel.conf <<'SYSCTL_EOF'
kernel.pid_max = 65536
kernel.kptr_restrict = 2
kernel.ftrace_enabled = 0
kernel.print-fatal-signals = 0
kernel.printk_devkmsg = off
kernel.stack_tracer_enabled = 0
kernel.ftrace_dump_on_oops = 0
kernel.tracepoint_printk = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.printk = 3	3	3	3
kernel.perf_cpu_time_max_percent = 1
kernel.perf_event_max_sample_rate = 1
kernel.perf_event_paranoid = 3
kernel.sysrq = 0
kernel.kexec_load_disabled = 1
kernel.unprivileged_bpf_disabled = 1
kernel.unprivileged_userns_clone = 0
kernel.apparmor_restrict_unprivileged_userns = 1
kernel.apparmor_restrict_unprivileged_unconfined = 1
net.core.bpf_jit_harden = 2
net.core.bpf_jit_enable = 0
net.core.bpf_jit_kallsyms = 0
kernel.panic_on_oops = 1
kernel.panic = -1
kernel.panic_on_warn = 1
kernel.unknown_nmi_panic = 1
kernel.panic_on_unrecovered_nmi = 1
kernel.panic_on_io_nmi = 1
kernel.hardlockup_panic = 1
kernel.panic_on_rcu_stall = 1
kernel.nmi_watchdog = 1
kernel.watchdog = 1
kernel.yama.ptrace_scope = 3
kernel.io_uring_disabled = 2
kernel.core_pattern = |/bin/false
kernel.core_uses_pid = 1
kernel.ctrl-alt-del = 0
kernel.shm_rmid_forced = 1
vm.unprivileged_userfaultfd = 0
vm.mmap_rnd_bits = 32
vm.mmap_rnd_compat_bits = 16
vm.mmap_min_addr = 65536
vm.memfd_noexec = 2
vm.legacy_va_layout = 0
vm.oom_dump_tasks = 0
kernel.split_lock_mitigate = 1
dev.tty.ldisc_autoload = 0
dev.tty.legacy_tiocsti = 0
dev.hpet.max-user-freq = 64
vm.max_map_count = 1048576
vm.swappiness = 1
kernel.oops_limit = 100
kernel.warn_limit = 100
user.max_user_namespaces = 31231
abi.vsyscall32 = 0
kernel.modprobe = /sbin/modprobe
kernel.hotplug = 
kernel.poweroff_cmd = /sbin/poweroff
vm.panic_on_oom = 0
user.max_cgroup_namespaces = 21136
user.max_ipc_namespaces = 21136
user.max_mnt_namespaces = 21136
user.max_net_namespaces = 21136
user.max_pid_namespaces = 21136
user.max_time_namespaces = 21136
user.max_uts_namespaces = 21136
SYSCTL_EOF

cat >/etc/sysctl.d/zz-hardened-fs.conf <<'SYSCTL_EOF'
fs.suid_dumpable = 0
fs.protected_fifos = 2
fs.protected_regular = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.binfmt_misc.status = 0
fs.verity.require_signatures = 1
SYSCTL_EOF

cat >/etc/sysctl.d/zz-hardened-ipv4.conf <<'SYSCTL_EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_all = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_ratelimit = 100
net.ipv4.icmp_ratemask = 88089
net.ipv4.icmp_msgs_per_sec = 1000
net.ipv4.icmp_msgs_burst = 50
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_local = 0
net.ipv4.conf.default.accept_local = 0
net.ipv4.conf.all.shared_media = 0
net.ipv4.conf.default.shared_media = 0
net.ipv4.conf.all.arp_filter = 1
net.ipv4.conf.default.arp_filter = 1
net.ipv4.conf.all.arp_ignore = 2
net.ipv4.conf.default.arp_ignore = 2
net.ipv4.conf.default.arp_announce = 2
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.all.arp_accept = 0
net.ipv4.conf.default.arp_accept = 0
net.ipv4.conf.all.drop_gratuitous_arp = 1
net.ipv4.conf.default.drop_gratuitous_arp = 1
net.ipv4.conf.all.route_localnet = 0
net.ipv4.conf.default.route_localnet = 0
net.ipv4.conf.all.proxy_arp = 0
net.ipv4.conf.default.proxy_arp = 0
net.ipv4.conf.all.proxy_arp_pvlan = 0
net.ipv4.conf.default.proxy_arp_pvlan = 0
net.ipv4.conf.all.bc_forwarding = 0
net.ipv4.conf.default.bc_forwarding = 0
net.ipv4.conf.all.bootp_relay = 0
net.ipv4.conf.default.bootp_relay = 0
net.ipv4.conf.all.disable_policy = 0
net.ipv4.conf.default.disable_policy = 0
net.ipv4.conf.all.disable_xfrm = 0
net.ipv4.conf.default.disable_xfrm = 0
net.ipv4.conf.all.drop_unicast_in_l2_multicast = 1
net.ipv4.conf.default.drop_unicast_in_l2_multicast = 1
net.ipv4.ip_local_port_range = 32768	65535
net.ipv4.ping_group_range = 1	0
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_timestamps = 0
net.ipv4.tcp_fastopen = 0
net.ipv4.ipfrag_time = 15
net.ipv4.conf.all.forwarding = 0
net.ipv4.conf.default.forwarding = 0
net.ipv4.conf.all.mc_forwarding = 0
net.ipv4.conf.default.mc_forwarding = 0
net.ipv4.ipfrag_high_thresh = 4194304
net.ipv4.ip_unprivileged_port_start = 1024
net.ipv4.tcp_challenge_ack_limit = 2147483647
net.ipv4.tcp_min_snd_mss = 536
net.ipv4.tcp_synack_retries = 5
SYSCTL_EOF

cat >/etc/sysctl.d/zz-hardened-ipv6.conf <<'SYSCTL_EOF'
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.router_solicitations = 0
net.ipv6.conf.default.router_solicitations = 0
net.ipv6.conf.all.accept_ra_rtr_pref = 0
net.ipv6.conf.default.accept_ra_rtr_pref = 0
net.ipv6.conf.all.accept_ra_defrtr = 0
net.ipv6.conf.default.accept_ra_defrtr = 0
net.ipv6.conf.all.accept_ra_from_local = 0
net.ipv6.conf.default.accept_ra_from_local = 0
net.ipv6.conf.all.autoconf = 0
net.ipv6.conf.default.autoconf = 0
net.ipv6.conf.all.max_addresses = 1
net.ipv6.conf.default.max_addresses = 1
net.ipv6.conf.all.use_tempaddr = 2
net.ipv6.conf.default.use_tempaddr = 2
net.ipv6.conf.all.addr_gen_mode = 2
net.ipv6.conf.default.addr_gen_mode = 2
net.ipv6.conf.all.accept_dad = 1
net.ipv6.conf.default.accept_dad = 1
net.ipv6.conf.all.enhanced_dad = 1
net.ipv6.conf.default.enhanced_dad = 1
net.ipv6.conf.all.accept_untracked_na = 0
net.ipv6.conf.default.accept_untracked_na = 0
net.ipv6.conf.all.drop_unsolicited_na = 1
net.ipv6.conf.default.drop_unsolicited_na = 1
net.ipv6.conf.all.proxy_ndp = 0
net.ipv6.conf.default.proxy_ndp = 0
net.ipv6.conf.all.suppress_frag_ndisc = 1
net.ipv6.conf.default.suppress_frag_ndisc = 1
net.ipv6.conf.all.disable_policy = 0
net.ipv6.conf.default.disable_policy = 0
net.ipv6.conf.all.drop_unicast_in_l2_multicast = 1
net.ipv6.conf.default.drop_unicast_in_l2_multicast = 1
net.ipv6.conf.all.seg6_enabled = 0
net.ipv6.conf.default.seg6_enabled = 0
net.ipv6.conf.all.rpl_seg_enabled = 0
net.ipv6.conf.default.rpl_seg_enabled = 0
net.ipv6.conf.all.ioam6_enabled = 0
net.ipv6.conf.default.ioam6_enabled = 0
net.ipv6.icmp.echo_ignore_all = 1
net.ipv6.icmp.echo_ignore_anycast = 1
net.ipv6.icmp.echo_ignore_multicast = 1
net.ipv6.icmp.ratelimit = 100
net.ipv6.max_dst_opts_number = 8
net.ipv6.max_hbh_opts_number = 8
net.ipv6.max_dst_opts_length = 65536
net.ipv6.max_hbh_length = 65536
net.ipv6.ip6frag_time = 15
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.all.mc_forwarding = 0
net.ipv6.conf.default.mc_forwarding = 0
net.ipv6.icmp.ratemask = 0-1,3-127
net.ipv6.ip6frag_high_thresh = 4194304
SYSCTL_EOF

cat >/etc/sysctl.d/zz-hardened-net.conf <<'SYSCTL_EOF'
net.core.devconf_inherit_init_net = 1
net.core.fb_tunnels_only_for_init_net = 1
net.core.xfrm_larval_drop = 1
net.mptcp.enabled = 0
net.netfilter.nf_conntrack_tcp_be_liberal = 0
net.netfilter.nf_conntrack_tcp_ignore_invalid_rst = 0
net.netfilter.nf_conntrack_tcp_loose = 0
net.netfilter.nf_conntrack_checksum = 1
net.netfilter.nf_conntrack_log_invalid = 0
net.netfilter.nf_hooks_lwtunnel = 0
SYSCTL_EOF

rm -f /etc/sysctl.d/99-hardened-kernel.conf \
    /etc/sysctl.d/99-hardened-fs.conf \
    /etc/sysctl.d/99-hardened-ipv4.conf \
    /etc/sysctl.d/99-hardened-ipv6.conf

# the net.netfilter.* keys only exist while the conntrack module is loaded
modprobe nf_conntrack 2>/dev/null || true

# The sysctl files above are shared by every distro and kernel: keep only the
# keys the running kernel has and accepts, the others are commented out with
# the reason, so `sysctl --system` applies cleanly and the files show what
# this kernel cannot do (e.g. `net.core.bpf_jit_enable` with
# CONFIG_BPF_JIT_ALWAYS_ON, keys added after the kernel version).
kernel_release=$(uname -r)
for conf in /etc/sysctl.d/zz-hardened-*.conf; do
    filtered=""
    while IFS= read -r line; do
        case "${line}" in
        '' | '#'*)
            filtered+="${line}"$'\n'
            continue
            ;;
        esac
        key=${line%%=*}
        key=${key//[[:space:]]/}
        value=${line#*=}
        value=${value#"${value%%[![:space:]]*}"}
        if [ ! -e "/proc/sys/${key//.//}" ]; then
            filtered+="# not available on kernel ${kernel_release}: ${line}"$'\n'
        elif ! sysctl -q -w "${key}=${value}" >/dev/null 2>&1; then
            filtered+="# rejected by kernel ${kernel_release}: ${line}"$'\n'
        else
            filtered+="${line}"$'\n'
        fi
    done <"${conf}"
    # `cat >` keeps the SELinux label of the file, a `mv` would not
    printf '%s' "${filtered}" >"${conf}"
done

# the distro files can still fail, e.g. a stock `kernel.yama.ptrace_scope = 1`
# once it is locked at 3, the zz- files are applied last and win
sysctl --system >/dev/null || true

# ------------------------------------------------------------------------ login.defs
# shadow-utils on RHEL does not implement the login(1) related keys (login and
# su come from util-linux), the ones it does not know only print a
# "configuration error - unknown item" warning, they are kept so the file
# carries the same policy as the other distros
if [ "${EL_MAJOR}" -ge 10 ]; then
    ENCRYPT_METHOD="ENCRYPT_METHOD YESCRYPT
YESCRYPT_COST_FACTOR 8"
else
    # no yescrypt in shadow-utils before EL10: EL8 (libxcrypt 4.1, shadow-utils
    # 4.6) has none at all, EL9 libxcrypt has it but shadow-utils 4.9 is built
    # without it (`chpasswd -c YESCRYPT` is rejected)
    ENCRYPT_METHOD="ENCRYPT_METHOD SHA512
SHA_CRYPT_MIN_ROUNDS 65536"
fi
cat >/etc/login.defs <<LOGIN_EOF
MAIL_DIR /var/spool/mail
ENV_SUPATH PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
ENV_PATH PATH=/usr/local/bin:/usr/bin
FAIL_DELAY 3
FAILLOG_ENAB yes
LOG_UNKFAIL_ENAB no
LOG_OK_LOGINS yes
SYSLOG_SU_ENAB yes
SYSLOG_SG_ENAB yes
TTYGROUP tty
TTYPERM 0600
UMASK 077
PASS_MAX_DAYS 128
PASS_MIN_DAYS 1
PASS_WARN_AGE 7
SYS_UID_MIN 201
SYS_UID_MAX 999
SYS_GID_MIN 201
SYS_GID_MAX 999
UID_MIN 1000
UID_MAX 60000
GID_MIN 1000
GID_MAX 60000
SUB_UID_MIN 100000
SUB_UID_MAX 600100000
SUB_UID_COUNT 65536
SUB_GID_MIN 100000
SUB_GID_MAX 600100000
SUB_GID_COUNT 65536
LOGIN_RETRIES 3
LOGIN_TIMEOUT 60
CHFN_RESTRICT rwh
DEFAULT_HOME yes
CREATE_HOME yes
USERGROUPS_ENAB yes
HOME_MODE 0700
NONEXISTENT /nonexistent
HUSHLOGIN_FILE .hushlogin
${ENCRYPT_METHOD}
LOGIN_EOF

# ------------------------------------------------------------------------------- dnf
# the dnf counterpart of the apt hardening (DNF_*)
dnf_set() {
    if grep -q "^$1=" /etc/dnf/dnf.conf; then
        sed -i "s/^$1=.*/$1=$2/" /etc/dnf/dnf.conf
    else
        sed -i "/^\[main\]/a $1=$2" /etc/dnf/dnf.conf
    fi
}
dnf_set gpgcheck 1
dnf_set localpkg_gpgcheck 1
dnf_set sslverify 1
dnf_set install_weak_deps False
dnf_set clean_requirements_on_remove True
dnf_set installonly_limit 2

# ------------------------------------------------------------------------------- ssh
groupadd sshusers 2>/dev/null || true
for u in "${ADMIN_USER}" test root; do
    if id "${u}" >/dev/null 2>&1; then
        usermod -aG sshusers "${u}"
    fi
done

# OpenSSH client (SSC_*): system-wide drop-in, the algorithms are restricted to
# the ones the installed client implements (`ssh -Q`), post-quantum hybrids
# first when available, so the `pqc` variants pass too where supported.
mkdir -p /etc/ssh/ssh_config.d
ssh_kex_available=$(ssh -Q kex)
ssh_kex="curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521"
if grep -qx 'mlkem768x25519-sha256' <<<"${ssh_kex_available}"; then
    ssh_kex="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com"
elif grep -qx 'sntrup761x25519-sha512@openssh.com' <<<"${ssh_kex_available}"; then
    ssh_kex="sntrup761x25519-sha512@openssh.com,${ssh_kex}"
fi
cat >/etc/ssh/ssh_config.d/00-hardening.conf <<SSH_CLIENT_EOF
Host *
    HashKnownHosts yes
    HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256
    KexAlgorithms ${ssh_kex}
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
SSH_CLIENT_EOF
chmod 0644 /etc/ssh/ssh_config.d/00-hardening.conf
# without `Include` in ssh_config the drop-in is prepended instead (the first
# value of a keyword wins)
if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/ssh_config\.d/' /etc/ssh/ssh_config; then
    ssh_merged=$(cat /etc/ssh/ssh_config.d/00-hardening.conf /etc/ssh/ssh_config)
    printf '%s\n' "${ssh_merged}" >/etc/ssh/ssh_config
    rm -f /etc/ssh/ssh_config.d/00-hardening.conf
fi
ssh -G localhost >/dev/null

mkdir -p /etc/ssh/sshd_config.d
cat >/etc/ssh/sshd_config.d/00-hardening.conf <<'SSH_EOF'
FingerprintHash SHA256
SyslogFacility AUTH
LogLevel VERBOSE
LoginGraceTime 30
PermitRootLogin no
StrictModes yes
MaxAuthTries 4
MaxSessions 4
HostbasedAuthentication no
IgnoreUserKnownHosts yes
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
KerberosAuthentication no
KerberosOrLocalPasswd no
KerberosTicketCleanup yes
GSSAPIAuthentication no
GSSAPICleanupCredentials yes
UsePAM yes
AuthenticationMethods publickey
DisableForwarding yes
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
X11Forwarding no
X11UseLocalhost yes
PrintMotd no
PrintLastLog yes
PermitUserEnvironment no
UseDNS no
TCPKeepAlive no
ClientAliveInterval 15
ClientAliveCountMax 3
MaxStartups 10:30:60
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
AcceptEnv LANG LC_*
Subsystem sftp /usr/libexec/openssh/sftp-server -f AUTHPRIV -l INFO
AllowGroups sshusers
SSH_EOF
# KexAlgorithms is not left to the crypto policy, which enables the DH groups
# (and group14-sha1 on EL8) and the NIST mlkem hybrids on EL10: post-quantum
# hybrids only where mlkem exists (OpenSSH >= 9.9, the `pqc` variant passes
# too), the modern set the installed sshd implements otherwise
if grep -qx 'mlkem768x25519-sha256' <<<"${ssh_kex_available}"; then
    sshd_kex="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com"
else
    sshd_kex=""
    for kex in sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp521 ecdh-sha2-nistp384 ecdh-sha2-nistp256; do
        if grep -qx "${kex}" <<<"${ssh_kex_available}"; then
            sshd_kex="${sshd_kex:+${sshd_kex},}${kex}"
        fi
    done
fi
echo "KexAlgorithms ${sshd_kex}" >>/etc/ssh/sshd_config.d/00-hardening.conf
chmod 0600 /etc/ssh/sshd_config.d/00-hardening.conf
# the stock sshd_config also defines the sftp subsystem: openssh >= 9.5 keeps
# the first definition (the drop-in above) but 8.0 (EL8) and 8.7 (EL9) reject
# the duplicate, so comment out the stock one
sed -i -E 's/^([[:space:]]*Subsystem[[:space:]]+sftp[[:space:]])/#\1/' /etc/ssh/sshd_config
# EL8 ships openssh 8.0, `Include` only exists since 8.2: put the drop-in at the
# top of sshd_config instead (the first value of a keyword wins). `cat >` keeps
# the SELinux label of the file, a `mv` would not
if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    sshd_merged=$(cat /etc/ssh/sshd_config.d/00-hardening.conf /etc/ssh/sshd_config)
    printf '%s\n' "${sshd_merged}" >/etc/ssh/sshd_config
    rm -f /etc/ssh/sshd_config.d/00-hardening.conf
fi
# EL8 passes the system-wide crypto policy to sshd as `-o` options, which
# override sshd_config: opt out so the ciphers/MACs above are the ones used
if [ -f /etc/sysconfig/sshd ] && grep -q 'CRYPTO_POLICY=' /etc/sysconfig/sshd; then
    sed -i -E 's/^#?[[:space:]]*CRYPTO_POLICY=.*/CRYPTO_POLICY=/' /etc/sysconfig/sshd
fi

sshd -t -f /etc/ssh/sshd_config
# the account used to drive the test must be allowed
# NOTE: no `cmd | grep -q` pipelines, `grep -q` exits as soon as it matches and
# the SIGPIPE it sends to `cmd` fails the script through `pipefail`
sshd_effective_config=$(sshd -T)
grep -qi '^allowgroups sshusers$' <<<"${sshd_effective_config}"
admin_groups=$(id -nG "${ADMIN_USER}")
grep -qw sshusers <<<"${admin_groups}"

systemctl enable sshd >/dev/null 2>&1 || true
systemctl restart sshd

# --------------------------------------------------------------------------- pam
# The RHEL way: the system-auth/password-auth stacks are generated by
# authselect, faillock, pwhistory and pwquality are tuned in their own
# configuration files under /etc/security/ instead of module arguments.
authselect_profiles=$(authselect list)
authselect_profile=sssd
for p in local minimal; do
    if awk '{ print $2 }' <<<"${authselect_profiles}" | grep -qx "${p}"; then
        authselect_profile=${p}
        break
    fi
done
authselect_available=$(authselect list-features "${authselect_profile}")
authselect_features=()
for f in with-faillock with-pwhistory without-nullok; do
    if grep -qx "${f}" <<<"${authselect_available}"; then
        authselect_features+=("${f}")
    fi
done
authselect select "${authselect_profile}" "${authselect_features[@]}" --force
authselect check

cat >/etc/security/faillock.conf <<'FAILLOCK_EOF'
audit
silent
deny = 5
unlock_time = 900
even_deny_root
FAILLOCK_EOF

# read by pam_pwhistory >= 1.5 (EL9+), EL8 only honours module arguments
cat >/etc/security/pwhistory.conf <<'PWHISTORY_EOF'
remember = 5
enforce_for_root
PWHISTORY_EOF

cat >/etc/security/pwquality.conf <<'PWQUALITY_EOF'
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
retry = 3
difok = 4
enforce_for_root
PWQUALITY_EOF

# `su` restricted to the wheel group, the stock file ships that rule commented out
sed -i -E 's/^#[[:space:]]*(auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]+use_uid)/\1/' /etc/pam.d/su
grep -qE '^auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]+use_uid$' /etc/pam.d/su
gpasswd -a "${ADMIN_USER}" wheel >/dev/null

# longer pause before the next authentication attempt, the stock RHEL `login`
# has no pam_faildelay rule, add it before the first auth rule
if ! grep -q pam_faildelay /etc/pam.d/login; then
    sed -i '0,/^auth/s//auth       optional     pam_faildelay.so delay=4000000\n&/' /etc/pam.d/login
fi
grep -qE '^auth[[:space:]]+optional[[:space:]]+pam_faildelay\.so[[:space:]]+delay=4000000' /etc/pam.d/login

# the stock RHEL `passwd` service only has the password stack, add the account
# stack so PAM_001 (`account required pam_unix` in passwd) is met, matching the
# Debian profile
if ! grep -qE '^account[[:space:]]' /etc/pam.d/passwd; then
    sed -i '0,/^password/s//account    include      system-auth\n&/' /etc/pam.d/passwd
fi
grep -qE '^account[[:space:]]+include[[:space:]]+system-auth' /etc/pam.d/passwd

# authselect `without-nullok` only covers the stacks it generates, the stock
# services that are not managed by it (e.g. sssd-shadowutils) keep `nullok`
for f in /etc/pam.d/*; do
    if [ -f "${f}" ] && [ ! -L "${f}" ] && grep -qw nullok "${f}"; then
        sed -i -E 's/[[:space:]]+nullok\b//' "${f}"
    fi
done

chmod 0644 /etc/pam.d/login /etc/pam.d/su /etc/pam.d/passwd

cat >/etc/security/limits.conf <<'LIMITS_EOF'
*    hard    core    0
*    soft    core    0
*    hard    maxlogins    10
*    soft    maxlogins    10
*    hard    maxsyslogins    10
*    soft    maxsyslogins    10
LIMITS_EOF

cat >/etc/profile.d/umask.sh <<'UMASK_EOF'
umask 027
UMASK_EOF
chmod 0644 /etc/profile.d/umask.sh

cat >/etc/profile.d/timeout.sh <<'SHELL_EOF'
TMOUT=600
readonly TMOUT
export TMOUT
SHELL_EOF
chmod 0644 /etc/profile.d/timeout.sh

# USR_017/USR_018: lock human accounts as soon as their password expires
touch /etc/default/useradd
if grep -q '^INACTIVE=' /etc/default/useradd; then
    sed -i 's/^INACTIVE=.*/INACTIVE=0/' /etc/default/useradd
else
    echo 'INACTIVE=0' >>/etc/default/useradd
fi
for u in "${ADMIN_USER}" test; do
    if id "${u}" >/dev/null 2>&1; then
        chage -I 0 "${u}"
    fi
done

# cloud-init hashed the admin password with SHA-512, re-hash it with yescrypt
# where shadow-utils supports it (EL10+), like the Debian default
if [ "${EL_MAJOR}" -ge 10 ]; then
    printf '%s:%s\n' "${ADMIN_USER}" "${ADMIN_USER}" | chpasswd -c YESCRYPT
fi

cat >/etc/audit/auditd.conf <<'AUDIT_EOF'
local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = root
log_format = RAW
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 8
num_logs = 5
priority_boost = 4
disp_qos = lossy
dispatcher = /sbin/audispd
name_format = NONE
max_log_file_action = ROTATE
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = HALT
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
enable_krb5 = no
krb5_principal = auditd
distribute_network = no
AUDIT_EOF
chmod 0640 /etc/audit/auditd.conf
chown root:root /etc/audit/auditd.conf

install -d -m 0750 -o root -g root /etc/audit/rules.d
cat >/etc/audit/rules.d/hardened.rules <<'AUDIT_RULES_EOF'
-D
-b 8192
-f 1
-w /etc/selinux/ -p wa -k MAC-policy
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy
-w /etc/audit/ -p wa -k auditconfig
-w /etc/libaudit.conf -p wa -k auditconfig
-w /etc/audit/rules.d/ -p wa -k auditrules
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/log/tallylog -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-w /etc/sudoers -p wa -k privileged
-w /etc/sudoers.d/ -p wa -k privileged
-w /var/log/sudo.log -p wa -k log_file
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /etc/sysctl.conf -p wa -k sysctl
-w /etc/sysctl.d/ -p wa -k sysctl
-e 2
AUDIT_RULES_EOF
chmod 0640 /etc/audit/rules.d/hardened.rules
chown root:root /etc/audit/rules.d/hardened.rules

install -d -m 0700 -o root -g root /var/log/audit
touch /var/log/sudo.log
chmod 0600 /var/log/sudo.log
chown root:root /var/log/sudo.log

systemctl enable auditd >/dev/null 2>&1 || true

cat >/etc/hosts <<'HOSTS_EOF'
127.0.0.1	localhost
127.0.0.1	localhost.localdomain
127.0.0.1	local
127.0.1.1	raudit-test
::1	localhost
::1	ip6-localhost
::1	ip6-loopback
fe00::0	ip6-localnet
ff00::0	ip6-mcastprefix
ff02::1	ip6-allnodes
ff02::2	ip6-allrouters
0.0.0.0	0.0.0.0
HOSTS_EOF

# RHEL keeps the shadow files root:root and unreadable (no `shadow` group)
for f in /etc/gshadow /etc/gshadow- /etc/shadow /etc/shadow-; do
    if [ -f "${f}" ]; then
        chown root:root "${f}"
        chmod 0000 "${f}"
    fi
done

if [ ! -f /etc/systemd/system.conf ]; then
    printf '[Manager]\n' >/etc/systemd/system.conf
fi
if ! grep -q '^CtrlAltDelBurstAction=' /etc/systemd/system.conf; then
    sed -i 's/^#\?CtrlAltDelBurstAction=.*/CtrlAltDelBurstAction=none/' /etc/systemd/system.conf
fi
grep -q '^CtrlAltDelBurstAction=none$' /etc/systemd/system.conf ||
    echo 'CtrlAltDelBurstAction=none' >>/etc/systemd/system.conf

# must leave NOPASSWD for cloud-init
cat >/etc/sudoers.d/99-hardening <<'SUDO_EOF'
Defaults env_reset
Defaults mail_badpass
Defaults use_pty
Defaults umask=0027
Defaults ignore_dot
Defaults passwd_timeout=1
Defaults logfile="/var/log/sudo.log"
Defaults lecture="always"
Defaults lecture_file="/usr/share/doc/sudo_lecture.txt"
SUDO_EOF
chmod 0440 /etc/sudoers.d/99-hardening
chown root:root /etc/sudoers.d/99-hardening

cat >/usr/share/doc/sudo_lecture.txt <<'LECTURE_EOF'
This host is audited. Every privileged command is logged and attributable.
Use the least privilege required, and never share credentials.
LECTURE_EOF
chmod 0644 /usr/share/doc/sudo_lecture.txt

visudo -cf /etc/sudoers.d/99-hardening >/dev/null

# The AlmaLinux cloud images mount /, /boot (xfs) and /boot/efi by UUID: keep
# their stock source and filesystem, only the mount options of /boot and the
# ESP are hardened, then the bind and tmpfs mounts are added. Only applies
# after a reboot, like on the other distros.
awk 'BEGIN { OFS = "\t" }
    /^[[:space:]]*(#|$)/ { next }
    $2 == "/tmp" || $2 == "/var/tmp" || $2 == "/dev/shm" || $2 == "/var" ||
        $2 == "/var/log" || $2 == "/var/log/audit" || $2 == "/home" { next }
    $2 == "/boot" { $4 = "defaults,nodev,nosuid,noexec" }
    $2 == "/boot/efi" {
        if ($4 ~ /umask=[0-9]+/) { gsub(/umask=[0-9]+/, "umask=0077", $4) }
        else { $4 = $4 ",umask=0077" }
    }
    { print }' /etc/fstab >/etc/fstab.new
cat >>/etc/fstab.new <<'FSTAB_EOF'
/var		/var	  none	bind,nodev,nosuid,noexec	0 0
/var/log	/var/log	  none	bind,nodev,nosuid,noexec	0 0
/var/log/audit	/var/log/audit none	bind,nodev,nosuid,noexec	0 0
/home		/home	  none	bind,nodev,nosuid,noexec	0 0
tmpfs		/tmp	  tmpfs	defaults,nodev,nosuid,noexec,mode=1777,size=512M	0 0
tmpfs		/var/tmp  tmpfs	defaults,nodev,nosuid,noexec,mode=1777,size=512M	0 0
tmpfs		/dev/shm  tmpfs	defaults,nodev,nosuid,noexec,mode=1777	0 0
FSTAB_EOF
cat /etc/fstab.new >/etc/fstab
rm -f /etc/fstab.new

install -d -m 1777 /var/tmp
install -d -m 0700 -o root -g root /var/log/audit
findmnt --verify --tab-file /etc/fstab >/dev/null || true

# the stock RHEL nginx.conf defines its own port 80 server, replace it by a
# minimal one so the redirect below is the only (default) server
cat >/etc/nginx/nginx.conf <<'NGINX_MAIN_EOF'
user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;

include /usr/share/nginx/modules/*.conf;

events {
    worker_connections 1024;
}

http {
    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for"';
    access_log /var/log/nginx/access.log main;

    sendfile on;
    tcp_nopush on;
    keepalive_timeout 65;
    types_hash_max_size 4096;
    server_tokens off;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    include /etc/nginx/conf.d/*.conf;
}
NGINX_MAIN_EOF
cat >/etc/nginx/conf.d/99-hardening.conf <<'NGINX_EOF'
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
add_header Referrer-Policy "no-referrer" always;

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}
NGINX_EOF
nginx -t
systemctl enable nginx >/dev/null 2>&1 || true
systemctl restart nginx

# ------------------------------------------------------------------------- grub
# RHEL boots BLS entries: the kernel command line lives in
# /boot/loader/entries/*.conf (EL9+) or the grubenv `kernelopts` (EL8) and is
# changed with grubby. /etc/default/grub is updated too so a later
# grub2-mkconfig or a new kernel keeps it. SELinux replaces AppArmor.
GRUB_ARGS="console=tty1 console=ttyS0 quiet loglevel=0 slab_nomerge slab_debug=FZ page_alloc.shuffle=1 init_on_alloc=1 init_on_free=1 pti=on randomize_kstack_offset=on vsyscall=none debugfs=off oops=panic module.sig_enforce=1 lockdown=integrity mce=0 kfence.sample_interval=100 vdso32=0 amd_iommu=force_isolation intel_iommu=on iommu=force iommu.passthrough=0 iommu.strict=1 efi=disable_early_pci_dma random.trust_bootloader=off random.trust_cpu=off extra_latent_entropy ia32_emulation=0 cfi=kcfi hardened_usercopy=1 remountsecure=3 mitigations=auto,nosmt nosmt spectre_v2=on spectre_bhi=on spec_store_bypass_disable=on l1tf=full,force mds=full tsx=off tsx_async_abort=full,nosmt kvm.nx_huge_pages=force l1d_flush=on mmio_stale_data=full,nosmt retbleed=auto,nosmt spec_rstack_overflow=safe-ret gather_data_sampling=force reg_file_data_sampling=on spectre_v2_user=on srbds=auto,nosmt hash_pointers=always selinux=1 enforcing=1 security=selinux"

grub_set() {
    if grep -q "^$1=" /etc/default/grub; then
        sed -i "s|^$1=.*|$1=$2|" /etc/default/grub
    else
        echo "$1=$2" >>/etc/default/grub
    fi
}
grub_set GRUB_TIMEOUT 0
grub_set GRUB_TIMEOUT_STYLE hidden
grub_set GRUB_TERMINAL console
if [ "${EL_MAJOR}" -ge 9 ]; then
    grub_set GRUB_CMDLINE_LINUX "\"${GRUB_ARGS}\""
fi
chmod 0644 /etc/default/grub

grub_mkconfig_help=$(grub2-mkconfig --help 2>&1 || true)
if grep -q -- '--update-bls-cmdline' <<<"${grub_mkconfig_help}"; then
    grub2-mkconfig --update-bls-cmdline -o /boot/grub2/grub.cfg
else
    grub2-mkconfig -o /boot/grub2/grub.cfg
fi

if [ "${EL_MAJOR}" -ge 9 ]; then
    grubby --update-kernel=ALL --args="${GRUB_ARGS}"
else
    # EL8 BLS entries read `options $kernelopts` from grubenv, a fixed 1 KiB
    # block: the hardened command line does not fit there (grub2-mkconfig and
    # grubby fail with "environment block too small"). Expand the variable in
    # the entries instead, they have no size limit.
    kernelopts=$(grub2-editenv - list | sed -n 's/^kernelopts=//p')
    for entry in /boot/loader/entries/*.conf; do
        if grep -q '\$kernelopts' "${entry}"; then
            test -n "${kernelopts}"
            sed -i "s|\$kernelopts|${kernelopts} ${GRUB_ARGS}|" "${entry}"
        else
            grubby --update-kernel="$(sed -n 's/^linux[[:space:]]\+//p' "${entry}" | sed 's|^|/boot|; s|^/boot/boot|/boot|')" --args="${GRUB_ARGS}"
        fi
    done
fi
grubby_info=$(grubby --info=DEFAULT)
grep -q 'lockdown=integrity' <<<"${grubby_info}"

# only the cron.d drop-ins must not be executable, the periodic scripts are
# executed by run-parts and keep their execute bit
find /etc/cron.d/ -type f -exec chmod 0644 {} \; 2>/dev/null || true
chmod 0600 /etc/crontab 2>/dev/null || true

# ------------------------------------------------- chrony, logging, DNS, USB
# chrony (CHR_*), rsyslog (RSL_*), systemd-coredump (CDM_*),
# systemd-journald (JRN_*), systemd-resolved (RSV_*), ProFTPD (PFT_*) and
# USBGuard (USB_*). The same block in every hardened profile, the distro
# differences keyed on the package manager. On RHEL also the system-wide
# crypto policy (CRP_*), dnf (DNF_*, above) and SELinux (SEL_*, below).
if command -v apt-get >/dev/null 2>&1; then
    CHRONY_CONF=/etc/chrony/chrony.conf
    CHRONY_KEYS=/etc/chrony/chrony.keys
    CHRONY_GROUP=_chrony
    PROFTPD_CONF=/etc/proftpd/proftpd.conf
    PROFTPD_USER=proftpd
    PROFTPD_GROUP=nogroup
    PROFTPD_MODULES='Include /etc/proftpd/modules.conf
<IfModule !mod_tls.c>
  LoadModule mod_tls.c
</IfModule>'
else
    CHRONY_CONF=/etc/chrony.conf
    CHRONY_KEYS=/etc/chrony.keys
    CHRONY_GROUP=chrony
    PROFTPD_CONF=/etc/proftpd.conf
    PROFTPD_USER=nobody
    PROFTPD_GROUP=nobody
    PROFTPD_MODULES='# mod_tls is built in
Include /etc/proftpd/modules.conf'
fi

# chrony: NTS authenticated sources only, the stock pools and the DHCP
# provided (`sourcedir`) servers are dropped; command port on loopback (the
# default) and the default unprivileged user
cat >"${CHRONY_CONF}" <<EOF
# rAudit hardened chrony configuration: NTS sources only
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
keyfile ${CHRONY_KEYS}
driftfile /var/lib/chrony/chrony.drift
ntsdumpdir /var/lib/chrony
makestep 1.0 3
rtcsync
leapsectz right/UTC
bindcmdaddress 127.0.0.1
bindcmdaddress ::1
EOF
chown root:root "${CHRONY_CONF}"
chmod 0644 "${CHRONY_CONF}"
touch "${CHRONY_KEYS}"
chown root:"${CHRONY_GROUP}" "${CHRONY_KEYS}"
chmod 0640 "${CHRONY_KEYS}"
# NTS key establishment resolves the servers by name: synchronize before
# systemd-resolved switches to strict DNS over TLS below. With systemd 255
# (Ubuntu 24.04) DNS over TLS needs TCP Fast Open, which the hardened
# net.ipv4.tcp_fastopen = 0 disables, name resolution then fails (RSV_002 warns)
systemctl restart chronyd 2>/dev/null || systemctl restart chrony
chronyc waitsync 12 0.1 >/dev/null 2>&1 || true

# rsyslog: log files 0640, every message forwarded to a log server. The
# stock RHEL imjournal module sets the 0644 mode of its state file with
# `FileCreateMode`, which is not a log file mode
cat >/etc/rsyslog.d/50-raudit-hardened.conf <<'EOF'
$FileCreateMode 0640
action(type="omfwd" target="loghost.invalid" port="514" protocol="tcp"
       action.resumeRetryCount="-1" queue.type="LinkedList" queue.size="1000")
EOF
chmod 0644 /etc/rsyslog.d/50-raudit-hardened.conf
systemctl enable rsyslog
systemctl restart rsyslog || true

# systemd-coredump: no core dump stored nor processed
mkdir -p /etc/systemd/coredump.conf.d
cat >/etc/systemd/coredump.conf.d/50-raudit-hardened.conf <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF

# systemd-journald: persistent, compressed, forwarded to rsyslog
mkdir -p /etc/systemd/journald.conf.d /var/log/journal
cat >/etc/systemd/journald.conf.d/50-raudit-hardened.conf <<'EOF'
[Journal]
Storage=persistent
Compress=yes
ForwardToSyslog=yes
EOF
systemctl restart systemd-journald || true

# systemd-resolved: DNSSEC and DNS over TLS enforced against a resolver
# supporting both (Quad9 refuses some networks), no LLMNR/mDNS, no compiled-in fallback servers. On RHEL
# NetworkManager keeps writing /etc/resolv.conf, resolved runs unused
mkdir -p /etc/systemd/resolved.conf.d
cat >/etc/systemd/resolved.conf.d/50-raudit-hardened.conf <<'EOF'
[Resolve]
DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com
DNSSEC=yes
DNSOverTLS=yes
LLMNR=no
MulticastDNS=no
FallbackDNS=
# every query to the servers above, not to the DHCP provided link servers
# (the QEMU resolver has no DNS over TLS)
Domains=~.
EOF
systemctl enable systemd-resolved || true
systemctl restart systemd-resolved || true

# ProFTPD: TLS 1.2+ required with a self-signed certificate, users jailed,
# no root login, no version in the banner, all in <Global>
if command -v proftpd >/dev/null 2>&1; then
    mkdir -p /etc/proftpd/ssl
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj /CN=raudit \
        -keyout /etc/proftpd/ssl/server.key -out /etc/proftpd/ssl/server.crt \
        2>/dev/null
    chmod 0600 /etc/proftpd/ssl/server.key
    cat >"${PROFTPD_CONF}" <<EOF
# rAudit hardened ProFTPD configuration
${PROFTPD_MODULES}

ServerName			"raudit"
ServerType			standalone
UseIPv6				off
Port				21
User				${PROFTPD_USER}
Group				${PROFTPD_GROUP}
MaxInstances			10

<Global>
  Umask				027
  AllowOverwrite		on
  DefaultRoot			~
  RootLogin			off
  ServerIdent			on "FTP server ready."
  Include			/etc/proftpd/raudit-tls.conf
</Global>
EOF
    cat >/etc/proftpd/raudit-tls.conf <<'EOF'
TLSEngine			on
TLSRequired			on
TLSProtocol			TLSv1.2 TLSv1.3
TLSCipherSuite			HIGH:!aNULL:!MD5:!3DES:!SHA1
TLSRSACertificateFile		/etc/proftpd/ssl/server.crt
TLSRSACertificateKeyFile	/etc/proftpd/ssl/server.key
EOF
    chown root:root "${PROFTPD_CONF}" /etc/proftpd/raudit-tls.conf
    chmod 0640 "${PROFTPD_CONF}" /etc/proftpd/raudit-tls.conf
    systemctl enable proftpd || true
    systemctl restart proftpd || true
fi

# USBGuard: the devices present now (QEMU tablet, hubs) are allowed by a
# generated policy, any other is blocked; IPC restricted to root, files 0600
# no USB bus at all on some cloud kernels (Debian `cloud-amd64`): empty
# rule set, every device blocked
if [ -d /sys/bus/usb/devices ]; then
    usbguard generate-policy >/etc/usbguard/rules.conf.new
else
    echo '# no USB bus' >/etc/usbguard/rules.conf.new
fi
mv /etc/usbguard/rules.conf.new /etc/usbguard/rules.conf
usbguard_set() {
    if grep -q "^$1=" /etc/usbguard/usbguard-daemon.conf; then
        sed -i "s|^$1=.*|$1=$2|" /etc/usbguard/usbguard-daemon.conf
    else
        echo "$1=$2" >>/etc/usbguard/usbguard-daemon.conf
    fi
}
usbguard_set RuleFile /etc/usbguard/rules.conf
usbguard_set ImplicitPolicyTarget block
usbguard_set PresentDevicePolicy apply-policy
usbguard_set PresentControllerPolicy keep
usbguard_set InsertedDevicePolicy apply-policy
usbguard_set IPCAllowedUsers root
usbguard_set IPCAllowedGroups ''
chown root:root /etc/usbguard/usbguard-daemon.conf /etc/usbguard/rules.conf
chmod 0600 /etc/usbguard/usbguard-daemon.conf /etc/usbguard/rules.conf
systemctl enable usbguard
systemctl restart usbguard || true

if command -v update-crypto-policies >/dev/null 2>&1; then
    # no SHA-1 (CRP_001), the ML-KEM hybrids where the PQ sub-policy exists
    # (EL9.6+, CRP_002/CRP_003), DEFAULT on EL8
    if [ -e /usr/share/crypto-policies/policies/modules/PQ.pmod ]; then
        update-crypto-policies --set DEFAULT:PQ
    else
        update-crypto-policies --set DEFAULT
    fi
fi

# SELinux stays enforcing (the cloud image default)
sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
setenforce 1 || true
# the files written above get the label of their directory, restore the
# policy ones (e.g. sshd_config, fstab, the sudo log)
restorecon -R /etc /var/log /usr/share/doc/sudo_lecture.txt >/dev/null 2>&1 || true

# unload the blacklisted and disabled modules that are already loaded (boot
# time drivers, cloud-init seed CD-ROM...), a module still in use stays loaded
# and the audit reports it
for m in ${MODULES_BLACKLIST} ${MODULES_DISABLED}; do
    if grep -q "^${m} " /proc/modules; then
        modprobe -r "${m}" 2>/dev/null || true
    fi
done

# runtime-only freeze, everything needed by the test is loaded at this point.
# it must not go in a sysctl.d file: applied at boot it would block the module
# loading the boot itself needs
sysctl -w kernel.modules_disabled=1

echo "HARDENED SETUP COMPLETE"
