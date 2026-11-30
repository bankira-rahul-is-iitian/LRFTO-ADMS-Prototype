import argparse
import csv
import os
import time

from collections import defaultdict, deque

import pandas as pd

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import (
    packet,
    ethernet,
    ether_types,
    ipv4,
    tcp,
    udp
)

try:
    import joblib
except Exception:
    joblib = None


# ============================================================
# COMMAND LINE ARGUMENTS
# ============================================================

def args_config():

    p = argparse.ArgumentParser()

    # Flow table configuration
    p.add_argument("--capacity", type=int, default=100)
    p.add_argument("--threshold", type=float, default=0.50)

    # Legacy polling interval
    p.add_argument("--poll-interval", type=float, default=1.0)

    # Adaptive telemetry intervals
    p.add_argument("--normal-interval", type=float, default=5.0)
    p.add_argument("--suspicious-interval", type=float, default=1.0)
    p.add_argument("--attack-interval", type=float, default=0.5)

    # Adaptive monitoring window
    p.add_argument("--monitor-window", type=float, default=10.0)

    # Adaptive thresholds
    p.add_argument("--suspicious-occupancy", type=float, default=0.40)
    p.add_argument("--attack-occupancy", type=float, default=0.70)

    p.add_argument("--packetin-threshold", type=float, default=10.0)
    p.add_argument("--newflow-threshold", type=float, default=5.0)

    # ML model
    p.add_argument(
        "--model",
        default="ml/gbdt_model.joblib"
    )

    # Mitigation
    p.add_argument(
        "--mitigate",
        action=argparse.BooleanOptionalAction,
        default=True
    )

    # CSV output
    p.add_argument(
        "--csv",
        default="results/controlled_experiments/mitigation_on/ON_5_DIAG_1.csv"
    )

    args, _ = p.parse_known_args()

    return args


# ============================================================
# RYU CONTROLLER
# ============================================================

class LRFTOADMS(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):

        super().__init__(*args, **kwargs)

        self.cfg = args_config()

        self.mac = defaultdict(dict)
        self.dps = {}

        # ----------------------------------------------------
        # ADAPTIVE TELEMETRY STATE
        # ----------------------------------------------------

        self.flow_occupancy = defaultdict(int)

        self.packetin_events = defaultdict(deque)

        self.newflow_events = defaultdict(deque)

        self.seen_flows = defaultdict(dict)

        self.telemetry_mode = defaultdict(
            lambda: "NORMAL"
        )

        self.next_poll = defaultdict(float)

        self.current_interval = defaultdict(
            lambda: self.cfg.normal_interval
        )

        self.telemetry_metrics = {}

        # ----------------------------------------------------
        # MACHINE LEARNING MODEL
        # ----------------------------------------------------

        self.model = None

        # ----------------------------------------------------
        # CSV CONFIGURATION
        # ----------------------------------------------------

        self.csv = self.cfg.csv

        csv_directory = os.path.dirname(self.csv)

        if csv_directory:
            os.makedirs(csv_directory, exist_ok=True)

        if not os.path.exists(self.csv):

            with open(self.csv, "w", newline="") as f:

                writer = csv.writer(f)

                writer.writerow([
                    "timestamp",
                    "dpid",
                    "src_ip",
                    "dst_ip",
                    "ip_proto",
                    "src_port",
                    "dst_port",
                    "priority",
                    "duration",
                    "packet_count",
                    "byte_count",
                    "DT",
                    "TP",
                    "TB",
                    "APAI",
                    "APS"
                ])

        # ----------------------------------------------------
        # LOAD GBDT MODEL
        # ----------------------------------------------------

        if joblib and os.path.exists(self.cfg.model):

            try:

                loaded_model = joblib.load(self.cfg.model)

                if isinstance(loaded_model, dict) and "model" in loaded_model:
                    self.model = loaded_model["model"]
                    self.model_features = loaded_model.get(
                        "features", ["DT", "TP", "TB", "APAI", "APS"]
                    )
                    self.model_labels = loaded_model.get("labels", {})
                else:
                    self.model = loaded_model
                    self.model_features = ["DT", "TP", "TB", "APAI", "APS"]
                    self.model_labels = {}

                self.logger.info(
                    "[MODEL] Loaded classifier: %s",
                    type(self.model).__name__
                )

            except Exception as e:

                self.logger.error(
                    "[MODEL] Loading failed: %s",
                    e
                )

        else:

            self.logger.warning(
                "[MODEL] Model unavailable. Monitoring only."
            )

        self.logger.info(
            "[ADAPTIVE] Controller initialized"
        )

        hub.spawn(self.monitor)


    # ========================================================
    # FLOW INSTALLATION
    # ========================================================

    def add_flow(
        self,
        dp,
        priority,
        match,
        actions,
        buffer_id=None,
        idle_timeout=600
    ):

        ofp = dp.ofproto
        parser = dp.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        if buffer_id is not None and buffer_id != ofp.OFP_NO_BUFFER:

            mod = parser.OFPFlowMod(
                datapath=dp,
                buffer_id=buffer_id,
                priority=priority,
                match=match,
                instructions=instructions,
                idle_timeout=idle_timeout
            )

        else:

            mod = parser.OFPFlowMod(
                datapath=dp,
                priority=priority,
                match=match,
                instructions=instructions,
                idle_timeout=idle_timeout
            )

        dp.send_msg(mod)


    # ========================================================
    # SWITCH FEATURES
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPSwitchFeatures,
        CONFIG_DISPATCHER
    )

    def features(self, ev):

        dp = ev.msg.datapath

        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # Table-miss entry
        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofp.OFPP_CONTROLLER,
                ofp.OFPCML_NO_BUFFER
            )
        ]

        self.add_flow(
            dp,
            0,
            match,
            actions,
            idle_timeout=0
        )

        self.logger.info(
            "[SWITCH] Features received from DPID=%s",
            dp.id
        )


    # ========================================================
    # SWITCH STATE MANAGEMENT
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )

    def state(self, ev):

        dp = ev.datapath

        if ev.state == MAIN_DISPATCHER:

            if dp.id not in self.dps:

                self.dps[dp.id] = dp

                self.next_poll[dp.id] = time.time()

                self.logger.info(
                    "[SWITCH] Connected DPID=%s",
                    dp.id
                )

        elif ev.state == DEAD_DISPATCHER:

            if dp.id in self.dps:

                del self.dps[dp.id]

                self.logger.info(
                    "[SWITCH] Disconnected DPID=%s",
                    dp.id
                )


    # ========================================================
    # PACKET-IN AND NEW-FLOW TRACKING
    # ========================================================

    def record_packetin(self, dp, flow_key):

        now = time.time()

        dpid = dp.id

        window = self.cfg.monitor_window

        # Count Packet-In events
        events = self.packetin_events[dpid]

        events.append(now)

        while events and now - events[0] > window:

            events.popleft()

        # Track new flow keys
        seen = self.seen_flows[dpid]

        if flow_key not in seen:

            seen[flow_key] = now

            self.newflow_events[dpid].append(now)

        # Remove old flow keys
        new_events = self.newflow_events[dpid]

        while new_events and now - new_events[0] > window:

            new_events.popleft()

        expired = [
            key
            for key, timestamp in seen.items()
            if now - timestamp > window
        ]

        for key in expired:

            del seen[key]


    # ========================================================
    # ADAPTIVE TELEMETRY SCHEDULER
    # ========================================================

    def update_adaptive_scheduler(self, dp):

        dpid = dp.id

        window = self.cfg.monitor_window

        packet_rate = (
            len(self.packetin_events[dpid]) / window
        )

        newflow_rate = (
            len(self.newflow_events[dpid]) / window
        )

        occupancy = (
            self.flow_occupancy[dpid]
            / max(self.cfg.capacity, 1)
        )

        # ----------------------------------------------------
        # ATTACK MONITORING STATE
        # ----------------------------------------------------

        if (
            occupancy >= self.cfg.attack_occupancy
            or newflow_rate >= self.cfg.newflow_threshold * 2
            or packet_rate >= self.cfg.packetin_threshold * 2
        ):

            mode = "ATTACK"

            interval = self.cfg.attack_interval

        # ----------------------------------------------------
        # SUSPICIOUS STATE
        # ----------------------------------------------------

        elif (
            occupancy >= self.cfg.suspicious_occupancy
            or newflow_rate >= self.cfg.newflow_threshold
            or packet_rate >= self.cfg.packetin_threshold
        ):

            mode = "SUSPICIOUS"

            interval = self.cfg.suspicious_interval

        # ----------------------------------------------------
        # NORMAL STATE
        # ----------------------------------------------------

        else:

            mode = "NORMAL"

            interval = self.cfg.normal_interval

        previous = self.telemetry_mode[dpid]

        self.telemetry_mode[dpid] = mode

        self.current_interval[dpid] = interval

        self.telemetry_metrics[dpid] = {

            "occupancy": occupancy,

            "packetin_rate": packet_rate,

            "newflow_rate": newflow_rate

        }

        if previous != mode:

            self.logger.warning(
                "[ADAPTIVE] DPID=%s %s -> %s "
                "occupancy=%.2f "
                "packetin_rate=%.2f "
                "newflow_rate=%.2f "
                "interval=%.2fs",

                dpid,
                previous,
                mode,
                occupancy,
                packet_rate,
                newflow_rate,
                interval
            )


    # ========================================================
    # PACKET-IN HANDLER
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPPacketIn,
        MAIN_DISPATCHER
    )

    def packet_in(self, ev):

        msg = ev.msg

        dp = msg.datapath

        ofp = dp.ofproto

        parser = dp.ofproto_parser

        inport = msg.match["in_port"]

        pkt = packet.Packet(msg.data)

        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:

            return

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:

            return

        ip = pkt.get_protocol(ipv4.ipv4)

        t = pkt.get_protocol(tcp.tcp)

        u = pkt.get_protocol(udp.udp)

        # ----------------------------------------------------
        # EXTRACT FLOW INFORMATION
        # ----------------------------------------------------

        if ip:

            if t:

                protocol = "TCP"

                sport = t.src_port

                dport = t.dst_port

                proto_num = 6

            elif u:

                protocol = "UDP"

                sport = u.src_port

                dport = u.dst_port

                proto_num = 17

            else:

                protocol = str(ip.proto)

                sport = 0

                dport = 0

                proto_num = ip.proto

            flow_key = (
                ip.src,
                ip.dst,
                proto_num,
                sport,
                dport
            )

            self.record_packetin(dp, flow_key)

            self.logger.info(
                "[PACKET_IN] DPID=%s "
                "src_ip=%s dst_ip=%s "
                "protocol=%s "
                "src_port=%s dst_port=%s",

                dp.id,
                ip.src,
                ip.dst,
                protocol,
                sport,
                dport
            )

        else:

            self.record_packetin(
                dp,
                (eth.src, eth.dst, eth.ethertype)
            )

            self.logger.info(
                "[PACKET_IN] DPID=%s "
                "src_mac=%s dst_mac=%s",

                dp.id,
                eth.src,
                eth.dst
            )

        # Update adaptive state using incoming events
        self.update_adaptive_scheduler(dp)

        # If telemetry escalates, request an earlier poll
        if self.telemetry_mode[dp.id] != "NORMAL":

            self.next_poll[dp.id] = min(
                self.next_poll[dp.id],
                time.time()
            )

        # ----------------------------------------------------
        # MAC LEARNING
        # ----------------------------------------------------

        self.mac[dp.id][eth.src] = inport

        outport = self.mac[dp.id].get(
            eth.dst,
            ofp.OFPP_FLOOD
        )

        actions = [
            parser.OFPActionOutput(outport)
        ]

        # ----------------------------------------------------
        # INSTALL TCP/UDP 5-TUPLE FLOWS
        # ----------------------------------------------------

        if ip:

            if t:

                match = parser.OFPMatch(

                    in_port=inport,

                    eth_type=ether_types.ETH_TYPE_IP,

                    ip_proto=6,

                    ipv4_src=ip.src,

                    ipv4_dst=ip.dst,

                    tcp_src=t.src_port,

                    tcp_dst=t.dst_port

                )

            elif u:

                match = parser.OFPMatch(

                    in_port=inport,

                    eth_type=ether_types.ETH_TYPE_IP,

                    ip_proto=17,

                    ipv4_src=ip.src,

                    ipv4_dst=ip.dst,

                    udp_src=u.src_port,

                    udp_dst=u.dst_port

                )

            else:

                match = parser.OFPMatch(

                    in_port=inport,

                    eth_type=ether_types.ETH_TYPE_IP,

                    ipv4_src=ip.src,

                    ipv4_dst=ip.dst,

                    ip_proto=ip.proto

                )

        else:

            match = parser.OFPMatch(

                in_port=inport,
                eth_type=eth.ethertype,

                eth_dst=eth.dst

            )

        self.add_flow(

            dp,

            1,

            match,

            actions,

            buffer_id=msg.buffer_id

        )

        # ----------------------------------------------------
        # PACKET OUT
        # ----------------------------------------------------

        data = None

        if msg.buffer_id == ofp.OFP_NO_BUFFER:

            data = msg.data

        out = parser.OFPPacketOut(

            datapath=dp,

            buffer_id=msg.buffer_id,

            in_port=inport,

            actions=actions,

            data=data

        )

        dp.send_msg(out)


    # ========================================================
    # ADAPTIVE TELEMETRY MONITOR
    # ========================================================

    def monitor(self):

        while True:

            now = time.time()

            for dp in list(self.dps.values()):

                dpid = dp.id

                if now >= self.next_poll[dpid]:

                    try:

                        parser = dp.ofproto_parser

                        request = parser.OFPFlowStatsRequest(dp)

                        dp.send_msg(request)

                        self.next_poll[dpid] = (
                            now + self.current_interval[dpid]
                        )

                    except Exception as e:

                        self.logger.error(
                            "[TELEMETRY] DPID=%s error=%s",
                            dpid,
                            e
                        )

            hub.sleep(0.1)


    # ========================================================
    # FLOW STATISTICS REPLY
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPFlowStatsReply,
        MAIN_DISPATCHER
    )

    def stats(self, ev):

        dp = ev.msg.datapath

        dpid = dp.id

        entries = [

            stat

            for stat in ev.msg.body

            if stat.priority > 0

        ]

        now = time.time()

        self.flow_occupancy[dpid] = len(entries)

        # Update adaptive telemetry state
        self.update_adaptive_scheduler(dp)

        self.logger.info(
            "[TELEMETRY] DPID=%s "
            "mode=%s "
            "active_rules=%d "
            "interval=%.2fs",

            dpid,
            self.telemetry_mode[dpid],
            len(entries),
            self.current_interval[dpid]
        )

        # ----------------------------------------------------
        # CSV TELEMETRY COLLECTION
        # ----------------------------------------------------

        output_rows = []

        for stat in entries:

            match = stat.match

            src = match.get("ipv4_src", "")

            dst = match.get("ipv4_dst", "")

            proto = int(
                match.get("ip_proto", 0) or 0
            )

            sport = int(
                match.get(
                    "tcp_src",
                    match.get("udp_src", 0)
                ) or 0
            )

            dport = int(
                match.get(
                    "tcp_dst",
                    match.get("udp_dst", 0)
                ) or 0
            )

            duration = max(

                float(stat.duration_sec)
                + float(stat.duration_nsec) / 1e9,

                0.001

            )

            packet_count = int(stat.packet_count)

            byte_count = int(stat.byte_count)

            # Feature calculations
            DT = duration

            TP = max(packet_count, 1)

            TB = max(byte_count, 0)

            APAI = DT / TP

            APS = TB / TP

            output_rows.append([

                now,

                dpid,

                src,

                dst,

                proto,

                sport,

                dport,

                stat.priority,

                duration,

                packet_count,

                byte_count,

                DT,

                TP,

                TB,

                APAI,

                APS

            ])

        if output_rows:

            with open(
                self.csv,
                "a",
                newline=""
            ) as f:

                writer = csv.writer(f)

                writer.writerows(output_rows)

        # ----------------------------------------------------
        # SELECTIVE MITIGATION
        # ----------------------------------------------------

        limit = max(

            1,

            int(
                self.cfg.capacity
                * self.cfg.threshold
            )

        )

        if (

            self.cfg.mitigate

            and self.model is not None

            and len(entries) >= limit

        ):

            self.eviction(dp, entries)


    # ========================================================
    # ML-BASED SELECTIVE MITIGATION
    # ========================================================

    def eviction(self, dp, entries):

        if self.model is None:

            return

        candidates = []
        prediction_counts = {0: 0, 1: 0, 2: 0}

        # ----------------------------------------------------
        # CLASSIFY EACH FLOW
        # ----------------------------------------------------

        for stat in entries:

            match = stat.match

            duration = max(

                float(stat.duration_sec)
                + float(stat.duration_nsec) / 1e9,

                0.001

            )

            packet_count = max(
                int(stat.packet_count),
                1
            )

            byte_count = max(
                int(stat.byte_count),
                0
            )

            DT = duration

            TP = packet_count

            TB = byte_count

            APAI = DT / TP

            APS = TB / TP

            features = pd.DataFrame(

                [[DT, TP, TB, APAI, APS]],

                columns=[
                    "DT",
                    "TP",
                    "TB",
                    "APAI",
                    "APS"
                ]

            )

            try:

                prediction = int(
                    self.model.predict(features)[0]
                )

                # LIVE ML DIAGNOSTIC: inspect actual attacker-flow inference
                if match.get("ipv4_src") == "10.0.0.2":
                    probabilities = self.model.predict_proba(features)[0]
                    self.logger.warning(
                        "[LIVE-ML-CHECK] src=%s features=%s prediction=%s probabilities=%s",
                        match.get("ipv4_src"),
                        features.iloc[0].to_dict(),
                        prediction,
                        probabilities
                    )

                prediction_counts[prediction] = (
                    prediction_counts.get(prediction, 0) + 1
                )


            except Exception as e:

                self.logger.error(
                    "[ML] Prediction failed: %s",
                    e
                )

                continue

            # Dataset class 2 represents attack
            if prediction == 2:

                candidates.append(stat)
        self.logger.info(
            "[ML-DIAG] DPID=%s entries=%d predictions=%s",
            dp.id, len(entries), prediction_counts
        )

        if not candidates:

            self.logger.info(
                "[MITIGATION] No attack-classified flows on DPID=%s",
                dp.id
            )

            return

        # ----------------------------------------------------
        # LIMIT THE NUMBER OF DELETIONS
        # ----------------------------------------------------

        max_remove = max(

            1,

            int(self.cfg.capacity * 0.10)

        )

        delete_requests = 0

        for stat in candidates[:max_remove]:

            self.delete_rule(dp, stat)

            delete_requests += 1

            match = stat.match

            self.logger.warning(
                "[MITIGATION] DPID=%s "
                "Deletion request sent for attack-classified flow: %s",
                dp.id,
                match
            )

        self.logger.warning(
            "[MITIGATION] DPID=%s deletion_requests=%d",
            dp.id,
            delete_requests
        )


    # ========================================================
    # DELETE SELECTED FLOW
    # ========================================================

    def delete_rule(self, dp, stat):

        ofp = dp.ofproto

        parser = dp.ofproto_parser

        mod = parser.OFPFlowMod(

            datapath=dp,

            command=ofp.OFPFC_DELETE_STRICT,

            table_id=stat.table_id,

            priority=stat.priority,

            match=stat.match,

            out_port=ofp.OFPP_ANY,

            out_group=ofp.OFPG_ANY

        )

        dp.send_msg(mod)

