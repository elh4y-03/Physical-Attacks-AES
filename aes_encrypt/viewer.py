import numpy as np
import matplotlib.pyplot as plt

# 1. Chargement du fichier de traces
# Assurez-vous que le nom du fichier correspond à celui généré (ex: traces.npy ou waves.npy)
try:
    traces = np.load('traces_10000.npy') # Ou le chemin vers votre fichier
    print(f"Fichier chargé. Dimensions : {traces.shape}")
except FileNotFoundError:
    print("Erreur : Fichier .npy introuvable. Vérifiez le chemin.")
    exit()

# 2. Affichage de la première trace
plt.figure(figsize=(12, 6)) # Taille de l'image
plt.plot(traces[0], label='Trace 0') # On affiche la trace n°0 (la première)

# 3. Mise en forme du graphique
plt.title("Visualisation de la consommation de courant (AES - 1er tour/SubBytes)")
plt.xlabel("Temps (échantillons)")
plt.ylabel("Amplitude (Courant/Tension)")
plt.legend()
plt.grid(True, alpha=0.3)

# 4. Sauvegarde et Affichage
plt.savefig("visualisation_trace_aes.png") # Sauvegarde pour le rapport
plt.show()