#include <iostream>
#include <filesystem>
#include <fstream>
#include <sstream> 
#include <string>
#include <system_error>
#include <chrono>   
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include "SHA256.h" 
#include "Utils.h" 
#include <openssl/sha.h>

using namespace std;

class Detector
{
private:
    // Helper para formatear la fecha de ultima modificacion como string
    string obtenerFechaModificacion(const filesystem::path& archivo)
    {
        error_code ec;
        auto modificacion = filesystem::last_write_time(archivo, ec);
        if (ec)
        {
            return "Sin fecha";
        }

        auto horaSistema = chrono::time_point_cast<chrono::system_clock::duration>(
            modificacion - filesystem::file_time_type::clock::now() + chrono::system_clock::now()
        );
        time_t hora = chrono::system_clock::to_time_t(horaSistema);
        tm* fechalocal = localtime(&hora);

        if (fechalocal)
        {
            stringstream ss;
            ss << put_time(fechalocal, "%Y-%m-%d %H:%M:%S");
            return ss.str();
        }
        return "Fecha invalida";
    }

    // Helper para escapar cadenas con comillas en el CSV (protege rutas con comas)
    string escaparCSV(const string& campo)
    {
        string resultado = "\"";
        for (char c : campo)
        {
            if (c == '"')
            {
                resultado += "\"\""; // Doble comilla segun estandar RFC 4180
            }
            else
            {
                resultado += c;
            }
        }
        resultado += "\"";
        return resultado;
    }

public:
    string abrirArchivo()
    {
        string ruta;
        cout << "Ingresa tu ruta: " << endl;
        if (!getline(cin, ruta))
        {
            return "";
        }

        if (ruta.size() >= 2 && ruta.front() == '"' && ruta.back() == '"')
        {
            ruta = ruta.substr(1, ruta.size() - 2);
        }

        return ruta;
    }

    bool existeCarpeta(const filesystem::path& carpeta, error_code& ec)
    {
        ec.clear();
        if (!filesystem::exists(carpeta, ec) || ec)
        {
            return false;
        }
        if (!filesystem::is_directory(carpeta, ec) || ec)
        {
            return false;
        }
        return true;
    }

    bool esTXTYPNG(const filesystem::path& archivo) 
    {
        string extension = archivo.extension().string();
        transform(extension.begin(), extension.end(), extension.begin(), [](unsigned char caracter)
        {
            return static_cast<char>(tolower(caracter));
        });

        return extension == ".txt" || extension == ".png";
    }

    void mostrarMetaDatos(const filesystem::path& archivo)
    {
        cout << "Archivo: " << archivo.filename() << endl;
        cout << "Ruta: " << archivo << endl;

        if(archivo.extension().empty())
        {
            cout << "Extension: " << endl;
        } else
        {
            cout << "Extension: " << archivo.extension() << endl;
        }

        error_code ec;
        auto tamano = filesystem::file_size(archivo, ec);

        if(ec)
        {
            cout << "No se pudo obtener el tamano: " << ec.message() << endl;
        } else
        {
            cout << "Tamano: " << tamano << " bytes" << endl;
        }

        cout << "Ultima modificacion: " << obtenerFechaModificacion(archivo) << endl;
        cout << endl;
    }

    bool calcularHashParcial(const filesystem::path& archivo, uint64_t& hashOut)
    {
        constexpr size_t LIMITE_64KB = 65536;
        char buffer[LIMITE_64KB];

        ifstream flujo(archivo, ios::binary);
        if (!flujo.is_open())
        {
            return false;
        }

        flujo.read(buffer, LIMITE_64KB);
        streamsize bytesLeidos = flujo.gcount();

        uint64_t hash = 14695981039346656037ULL;
        const uint64_t primoFNV = 1099511628211ULL;

        for (streamsize i = 0; i < bytesLeidos; ++i)
        {
            hash = (hash * primoFNV) ^ static_cast<unsigned char>(buffer[i]); 
        }

        hashOut = hash;
        return true;
    }

    bool calcularSHA256Archivo(const filesystem::path& archivo, string& hashHexOut)
    {
        ifstream flujo(archivo, ios::binary);
        if (!flujo.is_open())
        {
            return false;
        }

        copy(begin(INITIAL_H), end(INITIAL_H), begin(H));

        constexpr size_t TAM_CHUNK = 65536;
        uint8_t bufferLectura[TAM_CHUNK];
        uint8_t bloque64[64];
        size_t bytesEnBloque = 0;
        uint64_t totalBytesLeidos = 0;

        while (flujo.good())
        {
            flujo.read(reinterpret_cast<char*>(bufferLectura), TAM_CHUNK);
            streamsize leidos = flujo.gcount();
            if (leidos <= 0) break;

            totalBytesLeidos += static_cast<uint64_t>(leidos);

            for (streamsize i = 0; i < leidos; ++i)
            {
                bloque64[bytesEnBloque++] = bufferLectura[i];
                if (bytesEnBloque == 64)
                {
                    compress_block(H, bloque64);
                    bytesEnBloque = 0;
                }
            }
        }

        const uint64_t bit_length = totalBytesLeidos * 8u;
        bloque64[bytesEnBloque++] = 0x80;

        if (bytesEnBloque > 56)
        {
            while (bytesEnBloque < 64)
            {
                bloque64[bytesEnBloque++] = 0x00;
            }
            compress_block(H, bloque64);
            bytesEnBloque = 0;
        }

        while (bytesEnBloque < 56)
        {
            bloque64[bytesEnBloque++] = 0x00;
        }

        for (int i = 0; i < 8; ++i)
        {
            bloque64[56 + i] = static_cast<uint8_t>((bit_length >> (56 - (8 * i))) & 0xFFu);
        }
        compress_block(H, bloque64);

        stringstream ss;
        for (size_t i = 0; i < 8; ++i)
        {
            ss << hex << setw(8) << setfill('0') << H[i];
        }

        hashHexOut = ss.str();
        return true;
    }

    bool etapa1AgruparPorTamano(const filesystem::path rutas[], const uintmax_t tamanos[], size_t cantidad, bool tieneMismoTamano[])
    {
        bool encontroGruposTamano = false;

        cout << "=== ETAPA 1: AGRUPACION POR TAMANO ===" << endl << endl;

        for (size_t i = 0; i < cantidad; i++)
        {
            bool tamanoYaProcesado = false;

            for (size_t j = 0; j < i; j++)
            {
                if (tamanos[j] == tamanos[i])
                {
                    tamanoYaProcesado = true;
                    break;
                }
            }
            if (tamanoYaProcesado) continue;

            size_t coincidenciasTamano = 0;
            for (size_t j = 0; j < cantidad; j++)
            {
                if (tamanos[j] == tamanos[i])
                {
                    coincidenciasTamano++;
                }
            }

            if (coincidenciasTamano < 2) continue;

            encontroGruposTamano = true;
            cout << "Grupo por tamano (" << tamanos[i] << " bytes):" << endl;

            for (size_t j = 0; j < cantidad; j++)
            {
                if (tamanos[j] == tamanos[i])
                {
                    tieneMismoTamano[j] = true;
                    cout << "  - " << rutas[j] << endl;
                }
            }
            cout << endl;
        }

        if (!encontroGruposTamano)
        {
            cout << "No se encontraron archivos con el mismo tamano." << endl << endl;
        }

        return encontroGruposTamano;
    }

    bool etapa2HashParcial(const filesystem::path rutas[], const uintmax_t tamanos[], size_t cantidad, 
                           const bool tieneMismoTamano[], uint64_t hashesParciales[], bool esCandidatoEtapa3[])
    {
        bool encontroCandidatos = false;
        bool hashCalculado[1000] = {false};

        cout << "Etapa 2: Hash parcial" << endl ;
        cout << "algoritmo FNV-1 64 bits, primeros 64 KB de cada archivo" << endl << endl;

        for (size_t j = 0; j < cantidad; j++)
        {
            if (tieneMismoTamano[j] && !hashCalculado[j])
            {
                uint64_t h = 0;
                if (calcularHashParcial(rutas[j], h))
                {
                    hashesParciales[j] = h;
                    hashCalculado[j] = true;
                }
                else
                {
                    cout << "[Aviso] No se pudo leer para hash parcial: " << rutas[j] << endl;
                }
            }
        }

        for (size_t j = 0; j < cantidad; j++)
        {
            if (!tieneMismoTamano[j] || !hashCalculado[j]) continue;

            bool hashYaProcesado = false;
            for (size_t k = 0; k < j; k++)
            {
                if (tieneMismoTamano[k] && hashCalculado[k] && 
                    tamanos[k] == tamanos[j] && hashesParciales[k] == hashesParciales[j])
                {
                    hashYaProcesado = true;
                    break;
                }
            }
            if (hashYaProcesado) continue;

            size_t coincidenciasHash = 0;
            for (size_t k = 0; k < cantidad; k++)
            {
                if (tieneMismoTamano[k] && hashCalculado[k] && 
                    tamanos[k] == tamanos[j] && hashesParciales[k] == hashesParciales[j])
                {
                    coincidenciasHash++;
                }
            }

            if (coincidenciasHash < 2) continue;

            encontroCandidatos = true;
            cout << "Candidatos Etapa 2 (Tamano: " << tamanos[j] << " bytes | Hash Parcial: " 
                 << hex << uppercase << hashesParciales[j] << dec << "):" << endl;

            for (size_t k = 0; k < cantidad; k++)
            {
                if (tieneMismoTamano[k] && hashCalculado[k] && 
                    tamanos[k] == tamanos[j] && hashesParciales[k] == hashesParciales[j])
                {
                    esCandidatoEtapa3[k] = true;
                    cout << "  -> " << rutas[k] << endl;
                }
            }
            cout << endl;
        }

        if (!encontroCandidatos)
        {
            cout << "No se encontraron candidatos duplicados tras aplicar el Hash Parcial." << endl << endl;
        }

        return encontroCandidatos;
    }

    void etapa3HashSHA256(const filesystem::path rutas[], const uintmax_t tamanos[], size_t cantidad,  //Funcion con hash en biblioteca
                          const bool esCandidatoEtapa3[], const uint64_t hashesParciales[],
                          const string& nombreArchivoCSV = "reporte_duplicados.csv")
    {
        string hashesCompletos[1000];
        bool shaCalculado[1000] = {false};
        bool encontroDuplicadosReales = false;
        uintmax_t espacioTotalDuplicado = 0;
        uintmax_t espacioRecuperableTotal = 0;
        size_t numeroGrupo = 0;

        cout << "=== Etapa 3: hash completo ===" << endl << endl;

        for (size_t k = 0; k < cantidad; k++)
        {
            if (esCandidatoEtapa3[k] && !shaCalculado[k])
            {
                string shaHex;
                if (calcularSHA256Archivo(rutas[k], shaHex))
                {
                    hashesCompletos[k] = shaHex;
                    shaCalculado[k] = true;
                }
                else
                {
                    cout << " No se pudo calcular SHA-256 para: " << rutas[k] << endl;
                }
            }
        }

        ofstream archivoCSV(nombreArchivoCSV, ios::out | ios::trunc);
        if (!archivoCSV.is_open())
        {
            cout << "No se pudo crear el archivo CSV: " << nombreArchivoCSV << endl;
        }
        else
        {
            archivoCSV << "\xEF\xBB\xBF";
            archivoCSV << "GrupoID,Estado,NombreDeArchivo,RutaCompleta,Extension,TamanoEnBytes,UltimaModificacion,Hash,CopiasEnGrupo,EspacioRecuperableGrupoBytes\n";
        }

        for (size_t k = 0; k < cantidad; k++)
        {
            if (!esCandidatoEtapa3[k] || !shaCalculado[k]) continue;

            bool shaYaProcesado = false;
            for (size_t m = 0; m < k; m++)
            {
                if (esCandidatoEtapa3[m] && shaCalculado[m] && 
                    tamanos[m] == tamanos[k] && hashesCompletos[m] == hashesCompletos[k])
                {
                    shaYaProcesado = true;
                    break;
                }
            }
            if (shaYaProcesado) continue;

            size_t coincidenciasSHA = 0;
            for (size_t m = 0; m < cantidad; m++)
            {
                if (esCandidatoEtapa3[m] && shaCalculado[m] && 
                    tamanos[m] == tamanos[k] && hashesCompletos[m] == hashesCompletos[k])
                {
                    coincidenciasSHA++;
                }
            }

            if (coincidenciasSHA < 2) continue;

            encontroDuplicadosReales = true;
            numeroGrupo++;
            uintmax_t espacioGrupo = tamanos[k] * coincidenciasSHA;
            uintmax_t recuperableGrupo = tamanos[k] * (coincidenciasSHA - 1);

            espacioTotalDuplicado += espacioGrupo;
            espacioRecuperableTotal += recuperableGrupo;

            cout << "  Archivos duplicados con hash de biblioteca (Grupo " << numeroGrupo << "):" << endl;
            cout << "  Total: " << hashesCompletos[k] << endl;
            cout << "  Tamano unitario: " << tamanos[k] << " bytes | Copias: " << coincidenciasSHA 
                 << " | Espacio grupo: " << espacioGrupo << " bytes | Recuperable: " << recuperableGrupo << " bytes" << endl;

            bool esPrimeroDelGrupo = true;
            for (size_t m = 0; m < cantidad; m++)
            {
                if (esCandidatoEtapa3[m] && shaCalculado[m] && 
                    tamanos[m] == tamanos[k] && hashesCompletos[m] == hashesCompletos[k])
                {
                    cout << "    * " << rutas[m] << endl;

                    if (archivoCSV.is_open()) //Escribe en el archivo csv
                    {
                        string estadoArchivo = esPrimeroDelGrupo ? "Original" : "Duplicado";
                        string nombre = rutas[m].filename().string();
                        string rutaStr = rutas[m].string();
                        string extension = rutas[m].extension().empty() ? "Sin extension" : rutas[m].extension().string();
                        string fechaMod = obtenerFechaModificacion(rutas[m]);

                        archivoCSV << numeroGrupo << ","
                                   << escaparCSV(estadoArchivo) << ","
                                   << escaparCSV(nombre) << ","
                                   << escaparCSV(rutaStr) << ","
                                   << escaparCSV(extension) << ","
                                   << tamanos[m] << ","
                                   << escaparCSV(fechaMod) << ","
                                   << hashesCompletos[k] << ","
                                   << coincidenciasSHA << ","
                                   << recuperableGrupo << "\n";

                        esPrimeroDelGrupo = false;
                    }
                }
            }
            cout << endl;
        }

        if (!encontroDuplicadosReales) //Revisa si hubo duplicados en la etapa 2, pero no en la etapa 3
        {
            cout << "Sin archivo duplicado." << endl;
            if (archivoCSV.is_open())
            {
                archivoCSV << "No se encontraron archivos duplicados confirmados" << endl;
            }
        }
        else
        {
            cout << "Resumen" << endl;
            cout << "Espacio total ocupado por duplicados: " << espacioTotalDuplicado << " bytes" << endl;
            cout << "Espacio potencialmente recuperable:   " << espacioRecuperableTotal << " bytes" << endl;

            if (archivoCSV.is_open()) // Escribe dentro del csv
            {
                double recuperableMB = static_cast<double>(espacioRecuperableTotal) / (1024.0 * 1024.0);
                archivoCSV << "Total Grupos Duplicados," << numeroGrupo << "\n";
                archivoCSV << "Espacio Total Duplicado (Bytes)," << espacioTotalDuplicado << "\n";
                archivoCSV << "Espacio Potencialmente Recuperable (Bytes)," << espacioRecuperableTotal << "\n";
                archivoCSV << "Espacio Potencialmente Recuperable (MB)," << fixed << setprecision(2) << recuperableMB << "\n";
            }
        }

        if (archivoCSV.is_open())
        {
            archivoCSV.close();
            cout << "Reporte: " << filesystem::absolute(nombreArchivoCSV) << endl;
        }
    }

    void ejecutarDeduplicacion(const filesystem::path rutas[], const uintmax_t tamanos[], size_t cantidad)
    {
        bool tieneMismoTamano[1000] = {false};
        uint64_t hashesParciales[1000] = {0};
        bool esCandidatoEtapa3[1000] = {false};

        if (!etapa1AgruparPorTamano(rutas, tamanos, cantidad, tieneMismoTamano))
        {
            return;
        }

        if (!etapa2HashParcial(rutas, tamanos, cantidad, tieneMismoTamano, hashesParciales, esCandidatoEtapa3))
        {
            return;
        }

        etapa3HashSHA256(rutas, tamanos, cantidad, esCandidatoEtapa3, hashesParciales, "reporte_duplicados.csv");
    }

    void explorarArchivos(const filesystem::path& carpeta, filesystem::path rutas[], uintmax_t tamanos[], size_t& cantidad, size_t capacidad)
    {
        error_code ec;
        filesystem::directory_iterator it(carpeta, ec);
        filesystem::directory_iterator fin;

        if(ec)
        {
            cout << "No se puede leer la carpeta " << carpeta << ": " << ec.message() << endl;
            return;
        }

        while(it != fin)
        {
            const filesystem::directory_entry& entrada = *it;
            error_code ec2;
            const filesystem::file_status estado = entrada.symlink_status(ec2);

            if(ec2)
            {
                cout << "No se puede consultar " << entrada.path() << ": " << ec2.message() << endl;
            } else if(filesystem::is_directory(estado))
            {
                explorarArchivos(entrada.path(), rutas, tamanos, cantidad, capacidad);

            } else if(filesystem::is_regular_file(estado))
            {
                if(esTXTYPNG(entrada.path()))
                {
                    error_code errorTamano;
                    uintmax_t tamano = filesystem::file_size(entrada.path(), errorTamano);
                    if(errorTamano)
                    {
                        cout << "No se pudo obtener el tamano de " << entrada.path() << ": " << errorTamano.message()<< endl;
                    } else if(cantidad >= capacidad)
                    {
                        cout << "Se alcanzo el limite de archivos guardados" << endl;
                    } else
                    {
                        rutas[cantidad] = entrada.path();
                        tamanos[cantidad] = tamano;
                        cantidad++;
                        mostrarMetaDatos(entrada.path());
                    }
                }
            }

            it.increment(ec);
            if(ec)
            {
                cout << "Error en la carpeta en " << carpeta << ": " << ec.message() << endl;
                return;
            }
        }
    }
};

int main()
{
    constexpr size_t capacidad = 1000;
    filesystem::path rutas[capacidad];
    uintmax_t tamanos[capacidad];
    size_t cantidad = 0;
    Detector detector;
    string entrada = detector.abrirArchivo();

    if (entrada.empty())
    {
        cout << "Ruta vacia" << endl;
        return 1;
    }

    error_code ec;
    filesystem::path carpeta(entrada);

    if (!detector.existeCarpeta(carpeta, ec))
    {
        cout << "La ruta no es una carpeta valida o no existe" << endl;
        return 1;
    }

    cout << "Carpeta valida: " << carpeta << endl;
    cout << endl;
    detector.explorarArchivos(carpeta, rutas, tamanos, cantidad, capacidad);
    
    cout << "\nTotal de archivos filtrados encontrados: " << cantidad << endl << endl;
    
    detector.ejecutarDeduplicacion(rutas, tamanos, cantidad);

    return 0;
}