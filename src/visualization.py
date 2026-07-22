import folium


def generate_map(results, output_file):
    """
    Generate an interactive map of failed login attempts.
    """

    # Create world map
    attack_map = folium.Map(
        location=[20, 0],
        zoom_start=2
    )

    marker_count = 0

    for item in results:

        if item["lat"] is None or item["lon"] is None:
            continue

        marker_count += 1

        popup_text = f"""
        <b>IP:</b> {item['ip']}<br>
        <b>Country:</b> {item['country']}<br>
        <b>City:</b> {item['city']}
        """

        folium.Marker(
            location=[item["lat"], item["lon"]],
            popup=popup_text,
            tooltip=item["ip"]
        ).add_to(attack_map)

    attack_map.save(output_file)

    print(f"\nMap generated with {marker_count} markers.")