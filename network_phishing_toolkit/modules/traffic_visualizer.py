import plotly.express as px


def protocol_chart(frame):
    if "protocol" in frame.columns:
        protocols = frame["protocol"].fillna("Other").astype(str)
    else:
        protocols = frame.index.to_series().map(lambda _: "Other")
    counts = protocols.value_counts().rename_axis("Protocol").reset_index(name="Packets")
    return px.bar(
        counts, x="Protocol", y="Packets", text="Packets",
        color="Protocol", template="plotly_dark",
        color_discrete_sequence=["#35C8FF", "#3B82F6", "#36D399", "#F6C85F"],
    )


def timeline_chart(frame):
    if frame.empty or not {"timestamp", "packet_number"}.issubset(frame.columns):
        return None
    values = frame.copy()
    values["Packet"] = values["packet_number"].astype(str)
    return px.scatter(
        values, x="timestamp", y="Packet", color="protocol",
        hover_data=["source_ip", "destination_ip"],
        template="plotly_dark",
    )
